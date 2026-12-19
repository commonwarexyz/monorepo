//! Resolver service actor for QMDB sync over P2P.

use super::{Mailbox, handler, mailbox, metrics::Metrics as ResolverMetrics};
use crate::stateful::db::Subscriber as SnapshotSubscriber;
use commonware_actor::mailbox as actor_mailbox;
use commonware_codec::{Codec, Decode, Encode, Read};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Provider, Receiver, Sender};
use commonware_resolver::{Delivery, Fetch, Resolver, p2p};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell, telemetry::metrics::status,
};
use commonware_storage::{
    merkle::Family,
    qmdb::sync::{Request, Response, ServeError, Source},
    settle::settle,
};
use commonware_utils::{
    Array, NonZeroDuration,
    channel::{fallible::OneshotExt, oneshot},
    futures::Pool as FuturesPool,
};
use futures::future;
use rand_core::Rng;
use std::{
    iter::repeat_n,
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};

type Op<M> = <M as Source>::Op;
type SnapshotRoot<M> = <M as Source>::Digest;
type SyncMailbox<F, M> = Mailbox<F, Op<M>, SnapshotRoot<M>>;
type SyncMessage<F, M> = mailbox::Message<F, Op<M>, SnapshotRoot<M>>;
type Subscriber<F, M> = handler::Subscriber<Response<F, Op<M>, SnapshotRoot<M>>>;

/// Configuration for [`Actor`].
pub struct Config<N, D, B, M>
where
    N: Array,
    D: Provider<Name = N>,
    B: Blocker<Name = N>,
    M: Source,
    Op<M>: Read,
{
    /// Provider for the current peer set.
    pub peer_provider: D,

    /// Blocker used when peers send invalid data.
    pub blocker: B,

    /// Configuration for decoding operations in peer responses.
    ///
    /// Use the codec configuration of the database's operations, and the same value across the
    /// network. A narrower configuration than a peer's database fails to decode its honest
    /// responses, which blocks that peer, so sync from it never completes. Use `()` for
    /// operations that need no configuration. For variable-size operations, use the same size
    /// limits when computing the [network payload bound](super::max_payload_size).
    pub operation_codec_config: <Op<M> as Read>::Cfg,

    /// Capacity of resolver mailboxes.
    pub mailbox_size: NonZeroUsize,

    /// Local node identity if available.
    pub me: Option<N>,

    /// Request timeout.
    pub fetch_timeout: NonZeroDuration,

    /// Delay after an unresolved attempt before retrying its fetch.
    /// Zero permits immediate retries, subject to the sender's rate limit.
    pub fetch_retry_delay: Duration,

    /// Largest `max_ops` served in a peer's operations request. Larger requests get an error
    /// response.
    ///
    /// Peers fetching from this node must keep their `fetch_batch_size` (see
    /// [`SyncEngineConfig`](crate::stateful::db::SyncEngineConfig)) at or below this value, or
    /// this node rejects their oversized operations requests. Boundary requests have no such limit.
    pub max_serve_ops: NonZeroU64,

    /// Whether fetch requests are sent with network priority.
    pub priority_requests: bool,

    /// Whether responses are sent with network priority.
    pub priority_responses: bool,
}

/// A QMDB state sync resolver that fetches from peers and serves them from published snapshots.
///
/// See the [module docs](super) for the fetch and serve contract.
pub struct Actor<E, N, D, B, F, S, M>
where
    E: Clock + Spawner + Rng + Metrics,
    N: Array,
    D: Provider<Name = N>,
    B: Blocker<Name = N>,
    F: Family,
    S: Send + Sync + 'static,
    M: Source<Family = F> + Clone + 'static,
    Op<M>: Codec + Send + Clone + 'static,
{
    context: ContextCell<E>,
    config: Config<N, D, B, M>,
    subscriber: SnapshotSubscriber<S, M>,
    mailbox_rx: actor_mailbox::Receiver<SyncMessage<F, M>>,
    metrics: ResolverMetrics,
    next_id: u64,
    /// Outstanding snapshot reads for peers.
    serves: FuturesPool<'static, ()>,
    /// Outstanding fanout verdicts and subscriber cancellations.
    work: FuturesPool<'static, ()>,
}

impl<E, N, D, B, F, S, M> Actor<E, N, D, B, F, S, M>
where
    E: Clock + Spawner + Rng + Metrics,
    N: Array,
    D: Provider<Name = N>,
    B: Blocker<Name = N>,
    F: Family,
    S: Send + Sync + 'static,
    M: Source<Family = F> + Clone + 'static,
    Op<M>: Codec + Send + Clone + 'static,
    ServeError<F>: From<M::Error>,
{
    /// Creates the actor and its mailbox.
    pub fn new(
        context: E,
        cfg: Config<N, D, B, M>,
        subscriber: SnapshotSubscriber<S, M>,
    ) -> (Self, SyncMailbox<F, M>) {
        let metrics = ResolverMetrics::new(&context);
        let (mailbox_tx, mailbox_rx) =
            actor_mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        let mailbox = Mailbox::new(mailbox_tx);
        let actor = Self {
            context: ContextCell::new(context),
            config: cfg,
            subscriber,
            mailbox_rx,
            metrics,
            next_id: 0,
            serves: FuturesPool::default(),
            work: FuturesPool::default(),
        };
        (actor, mailbox)
    }

    /// Starts the actor, fetching and serving over `net`.
    pub fn start(mut self, net: (impl Sender<Name = N>, impl Receiver<Name = N>)) -> Handle<()> {
        spawn_cell!(self.context, self.run(net))
    }

    /// Multiplexes mailbox messages and resolver engine callbacks.
    async fn run(mut self, (sender, receiver): (impl Sender<Name = N>, impl Receiver<Name = N>)) {
        // Every handler entry is one message the network admitted on the channel, and peer
        // requests are dropped once the ready queue is full, so hold as many as the channel.
        let (handler_tx, mut handler_rx) =
            actor_mailbox::new(self.context.child("handler"), receiver.capacity());
        let handler = handler::Handler::new(handler_tx);
        let (engine, mut resolver_mailbox) = p2p::Engine::new(
            self.context.as_present().child("resolver"),
            p2p::Config {
                peer_provider: self.config.peer_provider.clone(),
                blocker: self.config.blocker.clone(),
                consumer: handler.clone(),
                producer: handler,
                mailbox_size: self.config.mailbox_size,
                me: self.config.me.clone(),
                fetch_timeout: self.config.fetch_timeout,
                fetch_retry_delay: self.config.fetch_retry_delay,
                priority_requests: self.config.priority_requests,
                priority_responses: self.config.priority_responses,
            },
        );
        let mut resolver_task = engine.start((sender, receiver));

        select_loop! {
            self.context,
            on_start => {
                let mailbox_message = async {
                    match self.mailbox_rx.recv().await {
                        Some(message) => Some(message),
                        None => future::pending().await,
                    }
                };
            },
            on_stopped => {
                return;
            },
            _ = &mut resolver_task => {
                return;
            },
            // Drive verdicts and subscription retirement independently of snapshot reads.
            _ = self.work.next_completed() => {},
            _ = self.serves.next_completed() => {},
            Some(message) = mailbox_message else continue => {
                self.handle_mailbox_message(&mut resolver_mailbox, message);
            },
            Some(message) = handler_rx.recv() else {
                return;
            } => match message {
                handler::EngineMessage::Deliver {
                    delivery,
                    value,
                    response,
                } => {
                    self.handle_deliver(delivery, value, response);
                }
                handler::EngineMessage::Produce { key, response } => {
                    self.handle_produce(key, response);
                }
            },
        }
    }

    /// Processes fetch requests.
    fn handle_mailbox_message<R>(&mut self, resolver: &mut R, message: SyncMessage<F, M>)
    where
        R: Resolver<Key = Request<F>, Subscriber = Subscriber<F, M>>,
    {
        match message {
            mailbox::Message::GetOperations { request, response } => {
                if response.is_closed() {
                    return;
                }

                // Give each caller a subscription that can be canceled independently.
                let id = self.next_id;
                self.next_id = self.next_id.checked_add(1).expect("request ID overflow");
                resolver.fetch(Fetch {
                    key: request,
                    subscriber: handler::Subscriber {
                        id,
                        reply: response.clone(),
                    },
                    span: tracing::Span::none(),
                });
                self.metrics.fetch_requests.inc();
                self.metrics.pending_requests.inc();

                // The reply receiver stays with the caller through every rejected candidate.
                // Closing it retires this exact subscription even while a verdict is pending.
                let mut resolver = resolver.clone();
                let pending_requests = self.metrics.pending_requests.clone();
                self.work.push(async move {
                    response.closed().await;
                    resolver.retain(move |_, subscriber| subscriber.id != id);
                    pending_requests.dec();
                });
            }
        }
    }

    /// Decodes a peer response and reports a verdict on it to the resolver (see the
    /// [module docs](super)).
    fn handle_deliver(
        &mut self,
        delivery: Delivery<Request<F>, Subscriber<F, M>>,
        value: bytes::Bytes,
        feedback_tx: oneshot::Sender<bool>,
    ) {
        // Queued deliveries can outlive their callers.
        let key = delivery.key;
        let mut subscribers = delivery.subscribers.into_vec();
        subscribers.retain(|(subscriber, _)| !subscriber.reply.is_closed());
        if subscribers.is_empty() {
            self.metrics.deliveries.inc(status::Status::Dropped);
            return;
        }

        // Leave subscriptions intact on invalid data so the resolver can retry.
        let cfg = (
            key.max_ops().get() as usize,
            self.config.operation_codec_config.clone(),
        );
        let response = match Response::<F, Op<M>, SnapshotRoot<M>>::decode_cfg(value, &cfg) {
            Ok(response)
                if matches!(
                    (&key, &response),
                    (Request::Operations { .. }, Response::Operations { .. })
                        | (Request::Boundary { .. }, Response::Boundary { .. })
                ) =>
            {
                response
            }
            _ => {
                self.metrics.deliveries.inc(status::Status::Invalid);
                feedback_tx.send_lossy(false);
                return;
            }
        };

        // A single recipient judges the candidate directly.
        if let [(subscriber, _)] = subscribers.as_slice() {
            let status = if subscriber.reply.try_send((response, feedback_tx)).is_ok() {
                status::Status::Success
            } else {
                status::Status::Dropped
            };
            self.metrics.deliveries.inc(status);
            return;
        }

        // Every recipient must consume or drop this candidate before a rejection can
        // trigger another delivery into its capacity-one reply channel.
        let count = subscribers.len();
        let mut verdicts = Vec::with_capacity(count);
        for ((subscriber, _), response) in subscribers.into_iter().zip(repeat_n(response, count)) {
            let (verdict, receiver) = oneshot::channel();
            if subscriber.reply.try_send((response, verdict)).is_ok() {
                verdicts.push(receiver);
            }
        }
        if verdicts.is_empty() {
            self.metrics.deliveries.inc(status::Status::Dropped);
            return;
        }
        self.metrics.deliveries.inc(status::Status::Success);
        self.work.push(async move {
            // All callers verify against the same history, so the first verdict in subscriber
            // order applies to all. A caller that drops its verdict sender abstains.
            let mut verdict = None;
            for receiver in verdicts {
                verdict = verdict.or(receiver.await.ok());
            }
            if let Some(verdict) = verdict {
                feedback_tx.send_lossy(verdict);
            }
        });
    }

    /// Serves a peer's request from the latest published snapshot.
    ///
    /// A request the snapshot cannot answer is counted and dropped. A read the runtime interrupts
    /// ends without a reply or a count, like a serve the stopping actor drops. Any other error is
    /// a storage failure and panics.
    fn handle_produce(&mut self, key: Request<F>, response_tx: oneshot::Sender<bytes::Bytes>) {
        if let Request::Operations { max_ops, .. } = key
            && max_ops > self.config.max_serve_ops
        {
            self.metrics.serve_requests.inc(status::Status::Dropped);
            return;
        }
        let Some((source, retry)) = self.subscriber.for_serve() else {
            self.metrics.serve_requests.inc(status::Status::Dropped);
            return;
        };
        let serve_requests = self.metrics.serve_requests.clone();

        self.serves.push(async move {
            // A moving lower bound can cancel the peer's next network attempt.
            // Retry once at publication. Release both the snapshot and any read
            // resources the error owns before waiting for its replacement.
            let mut result = source.serve(key).await.map_err(ServeError::from);
            drop(source);
            if result.as_ref().is_err_and(ServeError::is_absent)
                && let Some(next) = retry.await
            {
                result = next.serve(key).await.map_err(ServeError::from);
            }

            // Absence is the only error a request can select.
            if result.as_ref().is_err_and(ServeError::is_absent) {
                serve_requests.inc(status::Status::Failure);
                return;
            }
            let served = settle(
                result,
                format_args!("snapshot read failed while serving {key}"),
            );
            let Ok((response, _feedback)) = served else {
                return;
            };

            response_tx.send_lossy(response.encode());
            serve_requests.inc(status::Status::Success);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::db::{Publisher, p2p::max_payload_size};
    use bytes::Bytes;
    use commonware_actor::Feedback;
    use commonware_codec::{FixedSize as _, MaxEncodeSize as _, RangeCfg, util::max_items_size};
    use commonware_consensus::types::Height;
    use commonware_cryptography::{Hasher as _, Sha256, Signer as _, ed25519, sha256};
    use commonware_macros::select;
    use commonware_p2p::{
        Manager as _, Provider, TrackedPeers,
        simulated::{Link, Network, Oracle},
        utils::mocks::NoopBlocker,
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Error as RuntimeError, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef,
        deterministic, reschedule, telemetry::metrics::count_running_tasks,
    };
    use commonware_storage::{
        journal::{
            Error as JournalError,
            authenticated::Config as MerkleConfig,
            contiguous::{fixed::Config as FixedLogConfig, variable::Config as VariableLogConfig},
        },
        merkle::Error as MerkleError,
        mmr::{self, Location, Proof},
        qmdb::{Error as QmdbError, any::unordered::fixed, immutable::variable, keyless, sync},
        translator::TwoCap,
    };
    use commonware_utils::{
        NZDuration, NZU16, NZU32, NZU64, NZUsize,
        channel::{mpsc, oneshot},
        ordered::Set,
        probability,
        sequence::FixedBytes,
        sync::{AsyncMutex, Mutex, OwnedAsyncMutexGuard, TracedAsyncRwLock},
    };
    use futures::FutureExt as _;
    use std::{
        collections::BTreeMap,
        io::Error as IoError,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    #[derive(Clone, Debug)]
    struct DummyProvider;

    impl Provider for DummyProvider {
        type Name = ed25519::PublicKey;

        async fn peer_set(&mut self, _id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
            None
        }

        async fn subscribe(&mut self) -> commonware_p2p::PeerSetSubscription<Self::Name> {
            let (_tx, rx) = commonware_utils::channel::mpsc::unbounded_channel();
            rx
        }
    }

    type TestDb = fixed::Db<
        mmr::Family,
        deterministic::Context,
        sha256::Digest,
        sha256::Digest,
        Sha256,
        TwoCap,
        Sequential,
    >;

    /// Signals when a serve starts and lets the test pause storage calls while the actor runs.
    struct GatedSource<DB = TestDb> {
        db: Arc<TracedAsyncRwLock<DB>>,
        entered: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    }

    impl<DB> Clone for GatedSource<DB> {
        fn clone(&self) -> Self {
            Self {
                db: self.db.clone(),
                entered: self.entered.clone(),
            }
        }
    }

    impl<DB> GatedSource<DB> {
        fn new(label: &'static str, db: DB) -> Self {
            Self {
                db: Arc::new(TracedAsyncRwLock::new(label, db)),
                entered: Arc::default(),
            }
        }

        /// Resolves when the next serve enters this source.
        fn next_serve(&self) -> oneshot::Receiver<()> {
            let (entered, receiver) = oneshot::channel();
            *self.entered.lock() = Some(entered);
            receiver
        }
    }

    impl<DB> Source for GatedSource<DB>
    where
        DB: Source,
    {
        type Family = DB::Family;
        type Digest = DB::Digest;
        type Op = DB::Op;
        type Error = DB::Error;

        async fn serve(&self, request: Request<DB::Family>) -> sync::source::Result<Self> {
            if let Some(entered) = self.entered.lock().take() {
                entered.send_lossy(());
            }
            self.db.serve(request).await
        }
    }

    type TestOp = <GatedSource as Source>::Op;

    type TestBlocker = NoopBlocker<ed25519::PublicKey>;
    type TestActor = Actor<
        deterministic::Context,
        ed25519::PublicKey,
        DummyProvider,
        TestBlocker,
        mmr::Family,
        GatedSource,
        GatedSource,
    >;

    type TestResponse = Response<mmr::Family, TestOp, sha256::Digest>;
    type TestSubscriber = handler::Subscriber<TestResponse>;

    struct FeedbackSource {
        response: Mutex<Option<(TestResponse, sync::Feedback<TestResponse>)>>,
        buffer: Arc<AsyncMutex<()>>,
    }

    /// Failed reads keep the shared buffer checked out until the error is dropped.
    #[derive(Debug, thiserror::Error)]
    #[error("snapshot cannot answer the request")]
    struct Miss {
        _buffer: OwnedAsyncMutexGuard<()>,
    }

    impl From<Miss> for sync::ServeError<mmr::Family> {
        fn from(_: Miss) -> Self {
            Self::MissingSource
        }
    }

    impl Source for FeedbackSource {
        type Family = mmr::Family;
        type Digest = sha256::Digest;
        type Op = TestOp;
        type Error = Miss;

        async fn serve(&self, _request: Request<mmr::Family>) -> sync::source::Result<Self> {
            let buffer = self.buffer.clone().lock_owned().await;
            let (response, feedback) = self
                .response
                .lock()
                .take()
                .ok_or(Miss { _buffer: buffer })?;
            Ok((response, Some(feedback)))
        }
    }

    #[derive(Default)]
    struct Recorded {
        fetches: Vec<(Request<mmr::Family>, TestSubscriber)>,
        subscriptions: BTreeMap<Request<mmr::Family>, Vec<TestSubscriber>>,
        retains: usize,
    }

    /// Records registrations and cancellations across cloned resolver handles.
    #[derive(Clone, Default)]
    struct RecordingResolver(Arc<Mutex<Recorded>>);

    impl Resolver for RecordingResolver {
        type Key = Request<mmr::Family>;
        type Subscriber = TestSubscriber;

        fn fetch<T>(&mut self, fetch: T) -> Feedback
        where
            T: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        {
            let fetch = fetch.into();
            let mut recorded = self.0.lock();
            recorded.fetches.push((fetch.key, fetch.subscriber.clone()));
            recorded
                .subscriptions
                .entry(fetch.key)
                .or_default()
                .push(fetch.subscriber);
            Feedback::Ok
        }

        fn fetch_all<T>(&mut self, fetches: impl IntoIterator<Item = T>) -> Feedback
        where
            T: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        {
            for fetch in fetches {
                self.fetch(fetch);
            }
            Feedback::Ok
        }

        fn retain(
            &mut self,
            predicate: impl Fn(&Self::Key, &Self::Subscriber) -> bool + Send + 'static,
        ) -> Feedback {
            let mut recorded = self.0.lock();
            recorded.retains += 1;
            recorded.subscriptions.retain(|key, subscribers| {
                subscribers.retain(|subscriber| predicate(key, subscriber));
                !subscribers.is_empty()
            });
            Feedback::Ok
        }
    }

    fn test_delivery(
        key: Request<mmr::Family>,
        subscribers: impl IntoIterator<Item = TestSubscriber>,
    ) -> Delivery<Request<mmr::Family>, TestSubscriber> {
        Delivery {
            key,
            subscribers: subscribers
                .into_iter()
                .map(|subscriber| (subscriber, tracing::Span::none()))
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        }
    }

    /// Poll the actor's background work while waiting for a delivery verdict.
    async fn drive_verdict(
        actor: &mut TestActor,
        mut receiver: oneshot::Receiver<bool>,
    ) -> Result<bool, oneshot::error::RecvError> {
        loop {
            select! {
                result = &mut receiver => return result,
                _ = actor.work.next_completed() => {},
            }
        }
    }

    fn test_config<M>() -> Config<ed25519::PublicKey, DummyProvider, TestBlocker, M>
    where
        M: Source,
        Op<M>: Read<Cfg = ()>,
    {
        Config {
            peer_provider: DummyProvider,
            blocker: NoopBlocker::default(),
            operation_codec_config: (),
            mailbox_size: NZUsize!(16),
            me: None,
            fetch_timeout: NZDuration!(Duration::from_millis(10)),
            fetch_retry_delay: Duration::from_millis(10),
            max_serve_ops: NZU64!(16),
            priority_requests: false,
            priority_responses: false,
        }
    }

    fn test_actor(
        context: deterministic::Context,
        database: Option<GatedSource>,
        config: Config<ed25519::PublicKey, DummyProvider, TestBlocker, GatedSource>,
    ) -> (Publisher<GatedSource>, TestActor, LiveMailbox) {
        let publication_context = context.child("publication");
        let (mut publisher, subscriber) = Publisher::new(&publication_context);
        if let Some(database) = database {
            publisher.publish(Height::zero(), database);
        }
        let (actor, mailbox) = TestActor::new(context, config, subscriber);
        (publisher, actor, mailbox)
    }

    fn test_request_at(size: Location) -> Request<mmr::Family> {
        Request::Operations {
            size,
            start: Location::new(0),
            max_ops: NZU64!(1),
        }
    }

    fn db_config(suffix: &str) -> fixed::Config<TwoCap, Sequential> {
        let page_cache = CacheRef::new(NZU16!(101), NZUsize!(11));
        fixed::Config {
            merkle: MerkleConfig {
                partition: format!("{suffix}-mmr-metadata"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: FixedLogConfig {
                partition: format!("{suffix}-log-journal"),
                items_per_blob: NZU64!(7),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    async fn init_db(context: deterministic::Context, suffix: &str) -> GatedSource {
        let db = TestDb::init(context.child("db"), db_config(suffix), None)
            .await
            .expect("db init should succeed");
        GatedSource::new("test", db)
    }

    /// Create a database with one applied update.
    async fn init_seeded_db(context: deterministic::Context, suffix: &str) -> GatedSource {
        let db = TestDb::init(context.child("db"), db_config(suffix), None)
            .await
            .expect("db init should succeed");
        let key = Sha256::hash(&[suffix.as_bytes(), b"-key"]);
        let value = Sha256::hash(&[suffix.as_bytes(), b"-value"]);
        let batch = db
            .new_batch()
            .write(key, Some(value))
            .merkleize(&db)
            .await
            .expect("batch should merkleize");
        let db = db.apply_batch(batch).await.expect("batch should apply");
        GatedSource::new("test", db)
    }

    type LiveMailbox = SyncMailbox<mmr::Family, GatedSource>;
    type VariableKey = FixedBytes<32>;
    type VariableDb = variable::Db<
        mmr::Family,
        deterministic::Context,
        VariableKey,
        Bytes,
        Sha256,
        TwoCap,
        Sequential,
    >;
    type VariableOp = Op<VariableDb>;
    type VariableCodecConfig = <VariableOp as Read>::Cfg;

    /// Widest value the variable database tests decode.
    const MAX_VALUE_SIZE: usize = 4096;

    fn variable_codec_config(max_value_size: usize) -> VariableCodecConfig {
        ((), RangeCfg::from(..=max_value_size))
    }

    /// Bound on a variable operation whose values encode at most `max_value_size` bytes.
    fn max_variable_operation_size(max_value_size: usize) -> usize {
        let value = max_items_size(max_value_size, u8::SIZE);
        let set = VariableKey::SIZE + value;
        let commit = u8::SIZE + value + Location::MAX_ENCODE_SIZE;
        u8::SIZE + set.max(commit)
    }

    fn variable_db_config(
        suffix: &str,
        max_value_size: usize,
    ) -> variable::Config<TwoCap, VariableCodecConfig, Sequential> {
        variable::Config {
            merkle: MerkleConfig {
                partition: format!("{suffix}-merkle"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: VariableLogConfig {
                partition: format!("{suffix}-log"),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: variable_codec_config(max_value_size),
                page_cache: CacheRef::new(NZU16!(101), NZUsize!(11)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    /// Create a variable database, applying `entries` and `metadata` in one batch if any.
    async fn init_variable_db(
        context: deterministic::Context,
        suffix: &str,
        max_value_size: usize,
        entries: &[(VariableKey, Bytes)],
        metadata: Option<Bytes>,
    ) -> VariableDb {
        let db = VariableDb::init(context, variable_db_config(suffix, max_value_size), None)
            .await
            .unwrap();
        if entries.is_empty() && metadata.is_none() {
            return db;
        }
        let mut batch = db
            .new_batch()
            .with_inactivity_floor(Location::new(1))
            .with_metadata(metadata);
        for (key, value) in entries {
            batch = batch.set(key.clone(), value.clone());
        }
        let batch = batch.merkleize(&db).await.unwrap();
        db.apply_batch(batch).await.unwrap()
    }

    /// Two connected resolver services with distinct databases, indexed by peer.
    struct LivePair<DB>
    where
        GatedSource<DB>: Source<Family = mmr::Family>,
        sync::ServeError<mmr::Family>: From<<GatedSource<DB> as Source>::Error>,
    {
        /// Databases served by each peer.
        databases: [GatedSource<DB>; 2],
        publishers: [Publisher<GatedSource<DB>>; 2],
        /// Mailboxes for requesting data from peers.
        mailboxes: [SyncMailbox<mmr::Family, GatedSource<DB>>; 2],
        /// Actor counters used to observe admission and cancellation.
        metrics: [ResolverMetrics; 2],
        /// Actor handles used to verify that shutdown releases their child tasks.
        handles: Vec<Handle<()>>,
        /// Identities of each peer.
        peers: [ed25519::PublicKey; 2],
        /// Network oracle used to observe blocked peers.
        oracle: Oracle<ed25519::PublicKey, deterministic::Context>,
    }

    async fn spawn_live_pair(context: &deterministic::Context, prefix: &str) -> LivePair<TestDb> {
        // Independent replicas allow one database to serve while the other is locked.
        let databases = [
            init_db(context.child("database_0"), &format!("{prefix}-0")).await,
            init_db(context.child("database_1"), &format!("{prefix}-1")).await,
        ];
        assert_eq!(
            databases[0].db.read().await.root(),
            databases[1].db.read().await.root()
        );
        spawn_connected_pair(context, databases, (), TestOp::SIZE).await
    }

    /// Connect two replicas over reliable links, with wire timeouts beyond the
    /// one-second progress checks.
    async fn spawn_connected_pair<DB>(
        context: &deterministic::Context,
        databases: [GatedSource<DB>; 2],
        operation_codec_config: <Op<GatedSource<DB>> as Read>::Cfg,
        max_operation_size: usize,
    ) -> LivePair<DB>
    where
        DB: Send + Sync + 'static,
        GatedSource<DB>: Source<Family = mmr::Family>,
        Op<GatedSource<DB>>: Codec + Send + Clone + 'static,
        sync::ServeError<mmr::Family>: From<<GatedSource<DB> as Source>::Error>,
    {
        let max_serve_ops = NZU64!(16);
        let payload = max_payload_size::<mmr::Family, SnapshotRoot<GatedSource<DB>>>(
            max_serve_ops,
            max_operation_size,
        );
        // Reliable links isolate actor scheduling and database availability from packet loss.
        let peers = [1, 2].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            commonware_p2p::simulated::Config {
                max_size: commonware_p2p::max_message_size([payload]),
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            peers.clone(),
        )
        .await;
        network.start();

        let manager = oracle.manager();
        let link = Link {
            latency: Duration::from_millis(1),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        oracle
            .add_link(peers[0].clone(), peers[1].clone(), link.clone())
            .await
            .unwrap();
        oracle
            .add_link(peers[1].clone(), peers[0].clone(), link)
            .await
            .unwrap();

        // Start both actors and retain their task handles for cleanup.
        let mut publishers = Vec::new();
        let mut mailboxes = Vec::new();
        let mut metrics = Vec::new();
        let mut handles = Vec::new();
        for (index, peer) in peers.iter().enumerate() {
            let control = oracle.control(peer.clone());
            let net = control
                .register(0, Quota::per_second(NZU32!(100)))
                .await
                .unwrap();
            let publication_context = context.child(if index == 0 {
                "publication_0"
            } else {
                "publication_1"
            });
            let (mut publisher, subscriber) = Publisher::new(&publication_context);
            publisher.publish(Height::zero(), databases[index].clone());
            publishers.push(publisher);
            let (actor, mailbox) = Actor::<_, _, _, _, mmr::Family, _, _>::new(
                context.child(if index == 0 { "actor_0" } else { "actor_1" }),
                Config {
                    peer_provider: manager.clone(),
                    blocker: control,
                    operation_codec_config: operation_codec_config.clone(),
                    mailbox_size: NZUsize!(16),
                    me: Some(peer.clone()),
                    fetch_timeout: NZDuration!(Duration::from_secs(5)),
                    fetch_retry_delay: Duration::from_millis(10),
                    max_serve_ops,
                    priority_requests: false,
                    priority_responses: false,
                },
                subscriber,
            );
            metrics.push(actor.metrics.clone());
            mailboxes.push(mailbox);
            handles.push(actor.start(net));
        }

        LivePair {
            databases,
            publishers: publishers.try_into().ok().unwrap(),
            mailboxes: mailboxes.try_into().ok().unwrap(),
            metrics: metrics.try_into().ok().unwrap(),
            handles,
            peers,
            oracle,
        }
    }

    /// Wait for the actor to accept fetches. The resolver may still have them queued.
    async fn wait_for_fetches(
        context: &deterministic::Context,
        metrics: &ResolverMetrics,
        expected: u64,
    ) {
        select! {
            _ = async {
                while metrics.fetch_requests.get() < expected {
                    reschedule().await;
                }
            } => {},
            _ = context.sleep(Duration::from_secs(1)) => {
                panic!("actor did not process {expected} fetch requests");
            },
        }
    }

    /// Wait for all callers to release their reply channels.
    async fn wait_for_no_pending(context: &deterministic::Context, metrics: &ResolverMetrics) {
        select! {
            _ = async {
                while metrics.pending_requests.get() != 0 {
                    reschedule().await;
                }
            } => {},
            _ = context.sleep(Duration::from_secs(1)) => {
                panic!("actor retained a closed request");
            },
        }
    }

    /// Stop the actors and wait for their child tasks to exit.
    async fn shutdown_actors(
        context: &deterministic::Context,
        prefix: &str,
        handles: Vec<Handle<()>>,
    ) {
        // Establish that the selected prefix covers live work before testing its cleanup.
        let actor_prefix = format!("{prefix}_actor");
        assert!(
            count_running_tasks(context, &actor_prefix) > 0,
            "selected actor prefix should be running before abort"
        );

        // Stop all actor trees and wait for their resolver descendants to exit.
        for handle in handles {
            handle.abort();
            let _ = handle.await;
        }
        select! {
            _ = async {
                while count_running_tasks(context, &actor_prefix) != 0 {
                    reschedule().await;
                }
            } => {},
            _ = context.sleep(Duration::from_secs(1)) => {
                panic!("selected actor prefix remained after abort");
            },
        }
        assert_eq!(count_running_tasks(context, &actor_prefix), 0);
    }

    /// Obtain the response directly from its database for comparison with the P2P result.
    async fn expected_payload(db: &GatedSource, request: Request<mmr::Family>) -> Bytes {
        db.serve(request).await.unwrap().0.encode()
    }

    fn assert_operations_response(
        response: &Response<mmr::Family, TestOp, sha256::Digest>,
        request: Request<mmr::Family>,
        expected: &Bytes,
    ) {
        assert_eq!(&response.encode(), expected);
        let Response::Operations { proof, operations } = response else {
            panic!("operations request returned a boundary response");
        };
        assert_eq!(proof.leaves, request.size());
        assert!(!operations.is_empty());
    }

    /// A decodable operations response for testing request/response shape checks.
    fn encoded_fetch_payload_at(leaves: Location) -> Bytes {
        Response::<mmr::Family, TestOp, sha256::Digest>::Operations {
            proof: Proof {
                leaves,
                inactive_peaks: 0,
                digests: Vec::new(),
            },
            operations: Vec::new(),
        }
        .encode()
    }

    fn encoded_fetch_payload() -> Bytes {
        encoded_fetch_payload_at(Location::new(0))
    }

    #[test]
    fn captured_snapshot_survives_append_prune_and_publisher_close() {
        deterministic::Runner::default().start(|context| async move {
            // Commit one update.
            let cfg = db_config("captured_snapshot");
            let mut db = TestDb::init(context.child("initial"), cfg, None)
                .await
                .unwrap();
            let key = Sha256::hash(&[b"key"]);
            let first = db
                .new_batch()
                .write(key, Some(Sha256::hash(&[b"first"])))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(first).await.unwrap();
            db = db.commit().await.unwrap();

            // Capture applied data before durability, then queue reads without polling them.
            let batch = db
                .new_batch()
                .write(key, Some(Sha256::hash(&[b"applied"])))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
            let (next, snapshot) = db.snapshot().await.unwrap();
            db = next;
            let snapshot = Arc::new(snapshot);
            let size = db.bounds().end;
            let requests = [
                Request::Operations {
                    size,
                    start: db.sync_boundary(),
                    max_ops: NZU64!(16),
                },
                Request::Boundary {
                    size,
                    start: db.sync_boundary(),
                },
            ];
            let mut expected = Vec::new();
            for request in requests {
                expected.push(snapshot.serve(request).await.unwrap().0.encode());
            }
            let publication_context = context.child("publication");
            let (mut publisher, subscriber) = Publisher::new(&publication_context);
            publisher.publish(Height::zero(), snapshot);
            let (mut actor, _mailbox) =
                Actor::new(context.child("actor"), test_config(), subscriber);
            let responses = requests.map(|request| {
                let (response, receiver) = oneshot::channel();
                actor.handle_produce(request, response);
                receiver
            });

            // Append and prune past the captured state, then publish a replacement and close
            // the publisher.
            for value in 0u64..32 {
                let batch = db
                    .new_batch()
                    .write(key, Some(Sha256::hash(&[&value.to_be_bytes()])))
                    .merkleize(&db)
                    .await
                    .unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }
            db = db.commit().await.unwrap();
            let boundary = db.sync_boundary();
            assert!(boundary > size);
            db = db.prune(boundary).await.unwrap();
            let (_db, replacement) = db.snapshot().await.unwrap();
            publisher.publish(Height::new(1), Arc::new(replacement));
            drop(publisher);

            // A new request declines, and the queued reads serve the captured state.
            let (response, declined) = oneshot::channel();
            actor.handle_produce(requests[0], response);
            assert!(declined.await.is_err());
            for _ in 0..2 {
                actor.serves.next_completed().await;
            }
            for (response, expected) in responses.into_iter().zip(expected) {
                assert_eq!(response.await.unwrap(), expected);
            }
        });
    }

    /// A compact target can move before the client's retry timer fires. The original
    /// boundary request must be able to use the publication that catches up to it.
    #[test]
    fn compact_boundary_waits_for_the_applied_tip() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Hold publication at the bootstrap witness while applying a new commit.
            let config = keyless::fixed::CompactConfig {
                strategy: Sequential,
                witness: VariableLogConfig {
                    partition: "compact-boundary".into(),
                    items_per_section: NZU64!(4),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(NZU16!(101), NZUsize!(11)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                },
            };
            let db = keyless::fixed::CompactDb::<mmr::Family, _, sha256::Digest, Sha256, _>::init(
                context.child("db"),
                config,
                None,
            )
            .await
            .unwrap();
            let (db, initial) = db.snapshot().await.unwrap();
            let publication_context = context.child("publisher");
            let (mut publisher, subscriber) = Publisher::new(&publication_context);
            publisher.publish(Height::zero(), Arc::new(initial));
            let (mut actor, _mailbox) =
                Actor::new(context.child("actor"), test_config(), subscriber);
            let batch = db
                .new_batch()
                .append(Sha256::hash(&[b"value"]))
                .merkleize(&db)
                .await
                .unwrap();
            publisher.begin_apply();
            let db = db.apply_batch(batch).await.unwrap();

            // Make the only attempt for this target before the barrier starts.
            let size = db.size();
            let request = Request::Boundary {
                size,
                start: size - 1,
            };
            let expected = db.serve(request).await.unwrap().0.encode();
            let (sender, receiver) = oneshot::channel();
            actor.handle_produce(request, sender);
            assert!(actor.serves.next_completed().now_or_never().is_none());

            // The same request receives the proof without another network round trip.
            let (_db, snapshot) = db.snapshot().await.unwrap();
            publisher.publish(Height::new(1), Arc::new(snapshot));
            actor.serves.next_completed().await;
            assert_eq!(receiver.await.unwrap(), expected);
        });
    }

    #[test]
    fn produce_denied_before_publication() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, _mailbox) =
                test_actor(context.child("actor"), None, test_config());

            // An unpublished actor must release the peer request without waiting for a database.
            let (response_tx, response_rx) = oneshot::channel();
            actor.handle_produce(test_request_at(Location::new(1)), response_tx);
            assert!(response_rx.await.is_err());
        });
    }

    #[test]
    fn same_request_served_after_publication() {
        deterministic::Runner::default().start(|context| async move {
            // Publishing a source makes an initially unavailable actor able to serve.
            let (_publisher, mut actor, _mailbox) =
                test_actor(context.child("actor"), None, test_config());
            let db = init_db(context.child("resolver_db"), "resolver-after-publication").await;
            let size = db.db.read().await.bounds().end;
            let mut publisher = _publisher;
            publisher.publish(Height::zero(), db);

            // Drive the queued read to completion and check that the peer receives encoded data.
            let (response_tx, response_rx) = oneshot::channel();
            actor.handle_produce(test_request_at(size), response_tx);
            actor.serves.next_completed().await;

            let payload = response_rx
                .await
                .expect("publication must release the waiting request");
            assert!(!payload.is_empty());
        });
    }

    #[rstest::rstest]
    #[case::hit(false)]
    #[case::retry(true)]
    fn produce_drops_source_feedback_without_judging(#[case] retry: bool) {
        deterministic::Runner::default().start(|context| async move {
            // Two publications can share a reusable read buffer.
            let db = init_seeded_db(context.child("resolver_db"), "produce-feedback").await;
            let request = test_request_at(db.db.read().await.bounds().end);
            let (response, _) = db.serve(request).await.unwrap();
            let expected = response.encode();
            let (verdict, verdict_rx) = oneshot::channel();
            let (_, candidates) = mpsc::channel(1);
            let source = Arc::new(FeedbackSource {
                response: Mutex::new(Some((response, sync::Feedback::new(verdict, candidates)))),
                buffer: Arc::default(),
            });
            let publication_context = context.child("publication");
            let (mut publisher, subscriber) = Publisher::new(&publication_context);
            if retry {
                let initial = FeedbackSource {
                    response: Mutex::new(None),
                    buffer: source.buffer.clone(),
                };
                publisher.publish(Height::zero(), Arc::new(initial));
                publisher.begin_apply();
            } else {
                publisher.publish(Height::zero(), source.clone());
            }

            // A miss must release the buffer before waiting for the next publication.
            let (mut actor, _mailbox) =
                Actor::new(context.child("actor"), test_config(), subscriber);
            let (response_tx, response_rx) = oneshot::channel();
            actor.handle_produce(request, response_tx);
            if retry {
                assert!(actor.serves.next_completed().now_or_never().is_none());
                assert!(
                    source.buffer.try_lock().is_ok(),
                    "a failed read must release the buffer before retrying",
                );
                publisher.publish(Height::new(1), source);
            }

            // A server forwards the proof without judging its own response.
            actor.serves.next_completed().await;
            assert_eq!(response_rx.await.unwrap(), expected);
            assert!(verdict_rx.await.is_err());
        });
    }

    /// A source that holds a snapshot, signals when its first serve starts, and never finishes
    /// a serve.
    struct StalledSource<T> {
        _snapshot: T,
        started: Mutex<Option<oneshot::Sender<()>>>,
    }

    impl<T: Send + Sync> Source for StalledSource<T> {
        type Family = mmr::Family;
        type Digest = sha256::Digest;
        type Op = TestOp;
        type Error = sync::ServeError<mmr::Family>;

        async fn serve(&self, _request: Request<mmr::Family>) -> sync::source::Result<Self> {
            if let Some(started) = self.started.lock().take() {
                started.send_lossy(());
            }
            future::pending().await
        }
    }

    /// Stopping the actor drops its in-flight serves, so their snapshots stop holding the
    /// database's storage open.
    #[test]
    fn stopping_releases_in_flight_snapshots() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = db_config("stopped_serve");
            let db = TestDb::init(context.child("db"), cfg.clone(), None)
                .await
                .unwrap();
            let (db, snapshot) = db.snapshot().await.unwrap();
            drop(db);

            // Queue a serve of a stalled source that holds the only snapshot.
            let (started_tx, started) = oneshot::channel();
            let publication_context = context.child("publication");
            let (mut publisher, subscriber) = Publisher::new(&publication_context);
            publisher.publish(
                Height::zero(),
                Arc::new(StalledSource {
                    _snapshot: snapshot,
                    started: Mutex::new(Some(started_tx)),
                }),
            );
            let (mut actor, _mailbox) =
                Actor::new(context.child("actor"), test_config(), subscriber);
            let (response_tx, response_rx) = oneshot::channel();
            actor.handle_produce(test_request_at(Location::new(1)), response_tx);
            drop(publisher);

            // Only the serve holds the snapshot, and it keeps the storage open.
            let Err(err) = TestDb::init(context.child("blocked"), cfg.clone(), None).await else {
                panic!("reopen must fail while a serve holds a snapshot");
            };
            assert!(
                format!("{err:?}").contains("BlobAlreadyOpen"),
                "the snapshot must keep the blob open: {err:?}"
            );

            // Start the actor on a simulated network and wait for the serve to run.
            let peer = ed25519::PrivateKey::from_seed(1).public_key();
            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                commonware_p2p::simulated::Config {
                    max_size: 1 << 16,
                    max_peers_per_set: NZUsize!(1),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                [peer.clone()],
            )
            .await;
            network.start();
            let net = oracle
                .control(peer)
                .register(0, Quota::per_second(NZU32!(100)))
                .await
                .unwrap();
            let handle = actor.start(net);
            started.await.expect("the serve must start");

            // Stopping the actor drops the serve, so the reopen succeeds.
            handle.abort();
            let _ = handle.await;
            assert!(response_rx.await.is_err());
            TestDb::init(context.child("reopened"), cfg, None)
                .await
                .unwrap();
        });
    }

    #[test]
    fn produce_rejects_request_above_max_serve_ops() {
        deterministic::Runner::default().start(|context| async move {
            // Publish a usable source so the configured request bound is the only rejection cause.
            let (_publisher, mut actor, _mailbox) =
                test_actor(context.child("actor"), None, test_config());
            let db = init_db(context.child("resolver_db"), "resolver-unbounded-max-ops").await;
            let size = db.db.read().await.bounds().end;
            let mut publisher = _publisher;
            publisher.publish(Height::zero(), db);

            // Oversized requests must release their response channel before starting a read.
            let request = Request::Operations {
                size,
                start: Location::new(0),
                max_ops: NZU64!(1_000),
            };
            let (response_tx, response_rx) = oneshot::channel();
            actor.handle_produce(request, response_tx);

            assert!(response_rx.await.is_err());
        });
    }

    #[test]
    fn get_operations_registers_each_caller_and_cancels_exact_ids() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, _mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));

            // A delayed close waiter must preserve a fresh caller for the same key.
            let (old, old_rx) = mpsc::channel(1);
            actor.handle_mailbox_message(
                &mut resolver,
                mailbox::Message::GetOperations {
                    request,
                    response: old,
                },
            );
            let old_id = resolver.0.lock().fetches[0].1.id;
            drop(old_rx);
            let (fresh, fresh_rx) = mpsc::channel(1);
            actor.handle_mailbox_message(
                &mut resolver,
                mailbox::Message::GetOperations {
                    request,
                    response: fresh,
                },
            );
            let fresh_id = resolver.0.lock().fetches[1].1.id;
            assert_ne!(fresh_id, old_id);
            actor.work.next_completed().await;
            {
                let recorded = resolver.0.lock();
                assert_eq!(recorded.fetches.len(), 2);
                assert_eq!(recorded.retains, 1);
                assert_eq!(recorded.subscriptions[&request].len(), 1);
                assert_eq!(recorded.subscriptions[&request][0].id, fresh_id);
            }
            assert_eq!(actor.metrics.pending_requests.get(), 1);

            drop(fresh_rx);
            actor.work.next_completed().await;
            assert_eq!(resolver.0.lock().retains, 2);
            assert!(!resolver.0.lock().subscriptions.contains_key(&request));
            assert_eq!(actor.metrics.pending_requests.get(), 0);
            assert!(actor.work.is_empty());
        });
    }

    #[test]
    fn completed_request_cleanup_preserves_new_subscriber() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));
            let mut fetch = Box::pin(mailbox.serve(request));
            assert!(futures::poll!(fetch.as_mut()).is_pending());
            let message = actor.mailbox_rx.recv().await.unwrap();
            actor.handle_mailbox_message(&mut resolver, message);
            let delivery =
                test_delivery(request, resolver.0.lock().subscriptions[&request].clone());
            let (feedback, verdict) = oneshot::channel();
            actor.handle_deliver(delivery, encoded_fetch_payload(), feedback);
            let (_, feedback) = fetch.await.unwrap();
            feedback.unwrap().accept();
            assert!(verdict.await.unwrap());

            // The resolver retires the old subscription before a new caller arrives.
            resolver.0.lock().subscriptions.clear();
            let (response, receiver) = mpsc::channel(1);
            actor.handle_mailbox_message(
                &mut resolver,
                mailbox::Message::GetOperations { request, response },
            );

            // Delayed cleanup of the completed request must preserve the new subscription.
            actor.work.next_completed().await;
            {
                let recorded = resolver.0.lock();
                let subscribers = &recorded.subscriptions[&request];
                assert_eq!(subscribers.len(), 1);
                assert_eq!(subscribers[0].id, recorded.fetches[1].1.id);
            }
            assert_eq!(actor.metrics.pending_requests.get(), 1);

            drop(receiver);
            actor.work.next_completed().await;
            assert!(resolver.0.lock().subscriptions.is_empty());
            assert_eq!(actor.metrics.pending_requests.get(), 0);
            assert!(actor.work.is_empty());
        });
    }

    #[test]
    fn canceled_mailbox_request_is_skipped_before_registration() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));
            let mut fetch = Box::pin(mailbox.serve(request));
            assert!(futures::poll!(fetch.as_mut()).is_pending());
            drop(fetch);

            let message = actor.mailbox_rx.recv().await.unwrap();
            actor.handle_mailbox_message(&mut resolver, message);
            assert!(resolver.0.lock().fetches.is_empty());
            assert_eq!(actor.metrics.pending_requests.get(), 0);
            assert!(actor.work.is_empty());
        });
    }

    #[test]
    fn cancellation_before_resolver_admission_preserves_replacement() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let peer = ed25519::PrivateKey::from_seed(1).public_key();
            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                commonware_p2p::simulated::Config {
                    max_size: 1024,
                    max_peers_per_set: NZUsize!(1),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                [peer.clone()],
            )
            .await;
            network.start();
            let control = oracle.control(peer.clone());
            let net = control
                .register(0, Quota::per_second(NZU32!(100)))
                .await
                .unwrap();
            let (handler_tx, _handler_rx) =
                actor_mailbox::new(context.child("handler"), NZUsize!(8));
            let handler = handler::Handler::<mmr::Family, TestResponse>::new(handler_tx);
            let (engine, mut resolver) = p2p::Engine::new(
                context.child("resolver"),
                p2p::Config {
                    peer_provider: oracle.manager(),
                    blocker: control,
                    consumer: handler.clone(),
                    producer: handler,
                    mailbox_size: NZUsize!(8),
                    me: Some(peer),
                    fetch_timeout: NZDuration!(Duration::from_secs(5)),
                    fetch_retry_delay: Duration::from_millis(10),
                    priority_requests: false,
                    priority_responses: false,
                },
            );
            let (_publisher, mut actor, mailbox) =
                test_actor(context.child("actor"), None, test_config());
            let request = test_request_at(Location::new(1));

            // Queue the fetch and its exact cancellation before the resolver starts.
            let mut canceled = Box::pin(mailbox.serve(request));
            assert!(futures::poll!(canceled.as_mut()).is_pending());
            let message = actor.mailbox_rx.recv().await.unwrap();
            actor.handle_mailbox_message(&mut resolver, message);
            drop(canceled);
            actor.work.next_completed().await;

            let mut replacement = Box::pin(mailbox.serve(request));
            assert!(futures::poll!(replacement.as_mut()).is_pending());
            let message = actor.mailbox_rx.recv().await.unwrap();
            actor.handle_mailbox_message(&mut resolver, message);

            // This ready-queue predicate runs after both registrations and the cancellation.
            // Observing only the second ID proves the canceled subscription was removed.
            let (observed, mut observations) = mpsc::unbounded_channel();
            resolver.retain(move |_, subscriber| {
                observed.send(subscriber.id).unwrap();
                true
            });
            let handle = engine.start(net);
            let retained = select! {
                retained = observations.recv() => retained.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("resolver did not process queued cancellation");
                },
            };
            assert_eq!(retained, 1);
            assert!(observations.try_recv().is_err());
            assert_eq!(actor.metrics.pending_requests.get(), 1);

            drop(replacement);
            actor.work.next_completed().await;
            assert_eq!(actor.metrics.pending_requests.get(), 0);
            handle.abort();
            let _ = handle.await;
        });
    }

    #[test]
    fn partial_caller_cancellation_preserves_live_subscriber() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, _mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));
            let (canceled, canceled_rx) = mpsc::channel(1);
            let (live, mut live_rx) = mpsc::channel(1);
            for response in [canceled, live] {
                actor.handle_mailbox_message(
                    &mut resolver,
                    mailbox::Message::GetOperations { request, response },
                );
            }
            let subscribers = resolver.0.lock().subscriptions[&request].clone();
            let live_id = subscribers[1].id;
            let delivery = test_delivery(request, subscribers);

            // The delivery still names a caller whose response receiver has closed.
            drop(canceled_rx);
            actor.work.next_completed().await;
            assert_eq!(resolver.0.lock().subscriptions[&request][0].id, live_id);
            assert_eq!(actor.metrics.pending_requests.get(), 1);

            let payload = encoded_fetch_payload();
            let (feedback, verdict) = oneshot::channel();
            actor.handle_deliver(delivery, payload.clone(), feedback);
            let (response, feedback) = live_rx.recv().await.unwrap();
            assert_eq!(response.encode(), payload);
            feedback.send(true).unwrap();

            // A singleton verdict reaches the resolver without polling glue work.
            assert!(verdict.await.unwrap());
            drop(live_rx);
            actor.work.next_completed().await;
            assert!(!resolver.0.lock().subscriptions.contains_key(&request));
        });
    }

    #[test]
    fn request_id_exhaustion_precedes_submission() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, _mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));
            let (existing, _existing_rx) = mpsc::channel(1);
            actor.handle_mailbox_message(
                &mut resolver,
                mailbox::Message::GetOperations {
                    request,
                    response: existing,
                },
            );
            let existing_id = resolver.0.lock().fetches[0].1.id;
            actor.next_id = u64::MAX;
            let (response, mut receiver) = mpsc::channel(1);

            // Exhaustion panics before resolver submission can reuse an ID.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                actor.handle_mailbox_message(
                    &mut resolver,
                    mailbox::Message::GetOperations { request, response },
                );
            }));
            assert!(result.is_err());
            assert!(receiver.recv().await.is_none());
            let recorded = resolver.0.lock();
            assert_eq!(recorded.fetches.len(), 1);
            assert_eq!(recorded.fetches[0].1.id, existing_id);
            assert_eq!(actor.metrics.pending_requests.get(), 1);
        });
    }

    #[test]
    fn malformed_or_mismatched_delivery_preserves_waiting_caller() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, _mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = Request::Boundary {
                size: Location::new(1),
                start: Location::new(0),
            };
            let (response, mut receiver) = mpsc::channel(1);
            actor.handle_mailbox_message(
                &mut resolver,
                mailbox::Message::GetOperations { request, response },
            );
            let delivery =
                test_delivery(request, resolver.0.lock().subscriptions[&request].clone());

            // Both failures judge the original subscription and leave its caller waiting.
            for payload in [
                Bytes::from_static(b"malformed-response"),
                encoded_fetch_payload(),
            ] {
                let (feedback, validity) = oneshot::channel();
                actor.handle_deliver(delivery.clone(), payload, feedback);
                assert!(!validity.await.unwrap());
                assert_eq!(resolver.0.lock().subscriptions[&request].len(), 1);
                assert!(matches!(
                    receiver.try_recv(),
                    Err(mpsc::error::TryRecvError::Empty)
                ));
            }
            assert_eq!(resolver.0.lock().fetches.len(), 1);
        });
    }

    #[test]
    fn cancel_reopens_with_new_id_and_stale_delivery_cannot_drain_it() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, _mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));
            let (old, old_rx) = mpsc::channel(1);
            actor.handle_mailbox_message(
                &mut resolver,
                mailbox::Message::GetOperations {
                    request,
                    response: old,
                },
            );
            let old = resolver.0.lock().fetches[0].1.clone();
            drop(old_rx);
            actor.work.next_completed().await;

            let (fresh, mut fresh_rx) = mpsc::channel(1);
            let (later, mut later_rx) = mpsc::channel(1);
            for response in [fresh, later] {
                actor.handle_mailbox_message(
                    &mut resolver,
                    mailbox::Message::GetOperations { request, response },
                );
            }
            let fresh = resolver.0.lock().fetches[1].1.clone();
            let later = resolver.0.lock().fetches[2].1.clone();
            assert!(fresh.id > old.id);

            // A stale malformed delivery cannot consume either replacement's channel.
            let (feedback, verdict) = oneshot::channel();
            actor.handle_deliver(test_delivery(request, [old]), Bytes::new(), feedback);
            assert!(verdict.await.is_err());
            assert!(matches!(
                fresh_rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));

            // A captured snapshot reaches only its named recipient after later admission.
            let payload = encoded_fetch_payload();
            let (feedback, verdict) = oneshot::channel();
            actor.handle_deliver(test_delivery(request, [fresh]), payload.clone(), feedback);
            let (response, feedback) = fresh_rx.recv().await.unwrap();
            assert_eq!(response.encode(), payload);
            feedback.send(true).unwrap();
            assert!(verdict.await.unwrap());
            assert!(matches!(
                later_rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));

            let (feedback, verdict) = oneshot::channel();
            actor.handle_deliver(test_delivery(request, [later]), payload.clone(), feedback);
            let (response, feedback) = later_rx.recv().await.unwrap();
            assert_eq!(response.encode(), payload);
            feedback.send(true).unwrap();
            assert!(verdict.await.unwrap());
        });
    }

    #[test]
    fn delivery_without_live_recipient_is_unjudged() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, _mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));
            let (response, receiver) = mpsc::channel(1);
            actor.handle_mailbox_message(
                &mut resolver,
                mailbox::Message::GetOperations { request, response },
            );
            let delivery =
                test_delivery(request, resolver.0.lock().subscriptions[&request].clone());
            drop(receiver);

            let (feedback, verdict) = oneshot::channel();
            actor.handle_deliver(delivery, encoded_fetch_payload(), feedback);
            assert!(verdict.await.is_err());
            actor.work.next_completed().await;
            assert!(!resolver.0.lock().subscriptions.contains_key(&request));
        });
    }

    #[rstest::rstest]
    #[case(0)]
    #[case(1)]
    fn fanout_waits_for_slow_receipt_and_preserves_other_demand_on_cancel(
        #[case] first_to_reject: usize,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (_publisher, mut actor, mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));
            let mut first = Box::pin(mailbox.serve(request));
            let mut slow = Box::pin(mailbox.serve(request));
            assert!(futures::poll!(first.as_mut()).is_pending());
            assert!(futures::poll!(slow.as_mut()).is_pending());
            for _ in 0..2 {
                let message = actor.mailbox_rx.recv().await.unwrap();
                actor.handle_mailbox_message(&mut resolver, message);
            }
            if first_to_reject == 1 {
                std::mem::swap(&mut first, &mut slow);
            }
            let delivery =
                test_delivery(request, resolver.0.lock().subscriptions[&request].clone());
            let (feedback, mut verdict) = oneshot::channel();
            actor.handle_deliver(delivery, encoded_fetch_payload(), feedback);

            let (_, feedback) = first.await.unwrap();
            let mut retry = Box::pin(feedback.unwrap().reject());
            assert!(futures::poll!(retry.as_mut()).is_pending());
            assert!(actor.work.next_completed().now_or_never().is_none());
            assert!(matches!(
                verdict.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));

            // The rejecting caller leaves while the slow candidate is still queued.
            // A fresh registration must survive both the old closure and its verdict.
            drop(retry);
            actor.work.next_completed().await;
            let mut fresh = Box::pin(mailbox.serve(request));
            assert!(futures::poll!(fresh.as_mut()).is_pending());
            let message = actor.mailbox_rx.recv().await.unwrap();
            actor.handle_mailbox_message(&mut resolver, message);
            let (_, feedback) = slow.await.unwrap();
            let mut retry = Box::pin(feedback.unwrap().reject());
            assert!(futures::poll!(retry.as_mut()).is_pending());
            assert!(!drive_verdict(&mut actor, verdict).await.unwrap());
            {
                let recorded = resolver.0.lock();
                assert_eq!(recorded.fetches.len(), 3);
                let ids = recorded.subscriptions[&request]
                    .iter()
                    .map(|s| s.id)
                    .collect::<Vec<_>>();
                assert_eq!(
                    ids,
                    [
                        recorded.fetches[1 - first_to_reject].1.id,
                        recorded.fetches[2].1.id,
                    ]
                );
            }

            // Both channels have room for the retry, and neither surviving caller re-registers.
            let delivery =
                test_delivery(request, resolver.0.lock().subscriptions[&request].clone());
            let (feedback, verdict) = oneshot::channel();
            actor.handle_deliver(delivery, encoded_fetch_payload(), feedback);
            let (_, feedback) = retry.await.unwrap();
            feedback.accept();
            let (_, feedback) = fresh.await.unwrap();
            feedback.unwrap().accept();
            assert!(drive_verdict(&mut actor, verdict).await.unwrap());
            while actor.metrics.pending_requests.get() != 0 {
                actor.work.next_completed().await;
            }
            assert_eq!(resolver.0.lock().fetches.len(), 3);
            assert!(resolver.0.lock().subscriptions.is_empty());
        });
    }

    #[test]
    fn abandoned_fanout_is_unjudged_and_retracts_every_subscriber() {
        deterministic::Runner::default().start(|context| async move {
            let (_publisher, mut actor, _mailbox) = test_actor(context, None, test_config());
            let mut resolver = RecordingResolver::default();
            let request = test_request_at(Location::new(1));
            let mut receivers = Vec::new();
            for _ in 0..2 {
                let (response, receiver) = mpsc::channel(1);
                receivers.push(receiver);
                actor.handle_mailbox_message(
                    &mut resolver,
                    mailbox::Message::GetOperations { request, response },
                );
            }
            let delivery =
                test_delivery(request, resolver.0.lock().subscriptions[&request].clone());
            let (feedback, verdict) = oneshot::channel();
            actor.handle_deliver(delivery, encoded_fetch_payload(), feedback);
            drop(receivers);
            assert!(drive_verdict(&mut actor, verdict).await.is_err());
            while actor.metrics.pending_requests.get() != 0 {
                actor.work.next_completed().await;
            }
            assert!(resolver.0.lock().subscriptions.is_empty());
        });
    }

    #[test]
    fn concurrent_serves_complete_after_database_is_available() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Distinct response sizes identify the request each reply belongs to.
            let db = init_seeded_db(context.child("resolver_db"), "concurrent-serves").await;
            let size = db.db.read().await.bounds().end;
            let requests = [
                test_request_at(size),
                Request::Operations {
                    size,
                    start: Location::new(0),
                    max_ops: NZU64!(2),
                },
            ];
            let expected =
                futures::future::join_all(requests.map(|request| expected_payload(&db, request)))
                    .await;
            assert_ne!(expected[0], expected[1]);

            // Block both reads so the second request arrives while the first is still pending.
            let mut config = test_config();
            config.mailbox_size = NZUsize!(1);
            let guard = db.db.write().await;
            let (_publisher, mut actor, _mailbox) =
                test_actor(context.child("actor"), Some(db.clone()), config);
            let mut responses = requests.map(|request| {
                let (response, receiver) = oneshot::channel();
                actor.handle_produce(request, response);
                receiver
            });
            let reads_pending = actor.serves.next_completed().now_or_never().is_none();
            let replies_pending = responses.iter_mut().all(|response| {
                matches!(
                    response.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                )
            });

            // Restore database access before asserting, then finish both outstanding reads.
            drop(guard);
            assert!(reads_pending);
            assert!(
                replies_pending,
                "a pending read caused another serve to be dropped"
            );
            for _ in requests {
                actor.serves.next_completed().await;
            }
            for (response, expected) in responses.into_iter().zip(expected) {
                assert_eq!(response.await.unwrap(), expected);
            }
            assert!(actor.serves.is_empty());
        });
    }

    #[test]
    fn failed_serve_does_not_block_another_request() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let db = init_seeded_db(context.child("resolver_db"), "failed-serve").await;
            let size = db.db.read().await.bounds().end;
            let request = test_request_at(size);
            let expected = expected_payload(&db, request).await;
            let (_publisher, mut actor, _mailbox) =
                test_actor(context.child("actor"), Some(db), test_config());

            // Queue an unavailable history beside a request the database can serve.
            let (failed_tx, failed_rx) = oneshot::channel();
            actor.handle_produce(test_request_at(size + 1), failed_tx);
            let (response_tx, response_rx) = oneshot::channel();
            actor.handle_produce(request, response_tx);

            // Both reads finish independently, with only the unavailable request failing.
            for _ in 0..2 {
                actor.serves.next_completed().await;
            }
            assert!(failed_rx.await.is_err());
            assert_eq!(response_rx.await.unwrap(), expected);
            assert!(actor.serves.is_empty());
        });
    }

    /// A source whose every serve fails with the error `error` builds.
    struct FailingSource {
        error: fn() -> QmdbError<mmr::Family>,
        serves: AtomicUsize,
    }

    impl Source for FailingSource {
        type Family = mmr::Family;
        type Digest = sha256::Digest;
        type Op = TestOp;
        type Error = QmdbError<mmr::Family>;

        async fn serve(&self, _request: Request<mmr::Family>) -> sync::source::Result<Self> {
            self.serves.fetch_add(1, Ordering::Relaxed);
            Err((self.error)())
        }
    }

    type FailingActor = Actor<
        deterministic::Context,
        ed25519::PublicKey,
        DummyProvider,
        TestBlocker,
        mmr::Family,
        Arc<FailingSource>,
        Arc<FailingSource>,
    >;

    /// Publish a source whose serves fail with `error`, with an apply pending if `pending`.
    fn failing_actor(
        context: &deterministic::Context,
        error: fn() -> QmdbError<mmr::Family>,
        pending: bool,
    ) -> (
        Publisher<Arc<FailingSource>>,
        FailingActor,
        Arc<FailingSource>,
    ) {
        let source = Arc::new(FailingSource {
            error,
            serves: AtomicUsize::new(0),
        });
        let publication_context = context.child("publication");
        let (mut publisher, subscriber) = Publisher::new(&publication_context);
        publisher.publish(Height::zero(), source.clone());
        if pending {
            publisher.begin_apply();
        }
        let (actor, _mailbox) = Actor::new(context.child("actor"), test_config(), subscriber);
        (publisher, actor, source)
    }

    /// Returns whether a serve was counted with `status`.
    fn serve_counted(context: &deterministic::Context, status: &str) -> bool {
        let sample = format!("serve_requests_total{{status=\"{status}\"}}");
        context.encode().contains(&sample)
    }

    /// A failed read of the snapshot, or damaged data in it, is fatal to the actor.
    #[rstest::rstest]
    #[case::read(|| QmdbError::Journal(JournalError::Runtime(RuntimeError::ReadFailed)))]
    #[case::io(|| QmdbError::Journal(JournalError::Runtime(IoError::other("injected").into())))]
    #[case::rebuild(|| QmdbError::Merkle(MerkleError::Journal(JournalError::Runtime(RuntimeError::ReadFailed))))]
    #[case::corrupted(|| QmdbError::DataCorrupted("injected"))]
    #[should_panic(expected = "snapshot read failed")]
    fn serve_storage_fault_panics(#[case] error: fn() -> QmdbError<mmr::Family>) {
        deterministic::Runner::default().start(|context| async move {
            // A pending apply must not delay or retry a failed read.
            let (_publisher, mut actor, _source) = failing_actor(&context, error, true);
            let (response_tx, _response_rx) = oneshot::channel();
            actor.handle_produce(test_request_at(Location::new(1)), response_tx);
            actor.serves.next_completed().await;
        });
    }

    /// A read the runtime interrupts ends its serve at once, with no reply, retry or count.
    #[rstest::rstest]
    #[case::closed(|| QmdbError::Journal(JournalError::Runtime(RuntimeError::Closed)))]
    #[case::aborted(|| QmdbError::Merkle(MerkleError::Journal(JournalError::Runtime(RuntimeError::Aborted))))]
    fn interrupted_serve_ends_without_reply(#[case] error: fn() -> QmdbError<mmr::Family>) {
        deterministic::Runner::default().start(|context| async move {
            // A miss would wait here for the publication that ends the pending apply.
            let (_publisher, mut actor, source) = failing_actor(&context, error, true);
            let (response_tx, response_rx) = oneshot::channel();
            actor.handle_produce(test_request_at(Location::new(1)), response_tx);
            assert!(
                actor.serves.next_completed().now_or_never().is_some(),
                "an interrupted serve must not wait for a publication",
            );
            assert!(response_rx.await.is_err());
            assert_eq!(source.serves.load(Ordering::Relaxed), 1);
            assert!(!context.encode().contains("serve_requests_total{"));
        });
    }

    /// A request the snapshot cannot answer retries once after a pending publication, then is
    /// counted as failed and dropped.
    #[rstest::rstest]
    #[case::above_tip(|| QmdbError::Merkle(MerkleError::RangeOutOfBounds(Location::new(9))))]
    #[case::pruned(|| QmdbError::Journal(JournalError::ItemPruned(0)))]
    #[case::not_commit(|| QmdbError::NotCommitBoundary(Location::new(3)))]
    #[case::node_pruned(|| QmdbError::Merkle(MerkleError::ElementPruned(mmr::Position::new(0))))]
    fn unservable_request_retries_then_drops(#[case] error: fn() -> QmdbError<mmr::Family>) {
        deterministic::Runner::default().start(|context| async move {
            let (mut publisher, mut actor, source) = failing_actor(&context, error, true);
            let (response_tx, response_rx) = oneshot::channel();
            actor.handle_produce(test_request_at(Location::new(1)), response_tx);
            assert!(actor.serves.next_completed().now_or_never().is_none());
            assert_eq!(source.serves.load(Ordering::Relaxed), 1);

            // The publication that ends the apply releases the one retry.
            publisher.publish(Height::new(1), source.clone());
            actor.serves.next_completed().await;
            assert!(response_rx.await.is_err());
            assert_eq!(source.serves.load(Ordering::Relaxed), 2);
            assert!(serve_counted(&context, "Failure"));
            assert!(!serve_counted(&context, "Success"));
        });
    }

    /// No request makes the actor panic: a pruned snapshot answers or drops every size, start and
    /// count, at, around and far beyond what it holds.
    #[test]
    fn no_request_panics() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
            // Commit several batches, then prune so the snapshot starts above the first commit.
            let cfg = db_config("no_request_panics");
            let mut db = TestDb::init(context.child("db"), cfg, None).await.unwrap();
            let key = Sha256::hash(&[b"key"]);
            for value in 0u64..24 {
                let batch = db
                    .new_batch()
                    .write(key, Some(Sha256::hash(&[&value.to_be_bytes()])))
                    .merkleize(&db)
                    .await
                    .unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }
            db = db.commit().await.unwrap();
            let boundary = db.sync_boundary();
            db = db.prune(boundary).await.unwrap();
            let tip = *db.bounds().end;
            assert!(*boundary > 1 && *boundary < tip);
            let (_db, snapshot) = db.snapshot().await.unwrap();
            let publication_context = context.child("publication");
            let (mut publisher, subscriber) = Publisher::new(&publication_context);
            publisher.publish(Height::zero(), Arc::new(snapshot));
            let (mut actor, _mailbox) =
                Actor::new(context.child("actor"), test_config(), subscriber);

            // Cover every location the snapshot holds, its edges, and the family's limits.
            let max = *<mmr::Family as Family>::MAX_LEAVES;
            let mut locations: Vec<u64> = (0..=tip + 2).collect();
            locations.extend([max - 1, max]);
            let mut served = 0;
            let mut requests = 0;
            for &size in &locations {
                for &start in &locations {
                    let (size, start) = (Location::new(size), Location::new(start));
                    let shapes = [
                        Request::Boundary { size, start },
                        Request::Operations {
                            size,
                            start,
                            max_ops: NZU64!(1),
                        },
                        Request::Operations {
                            size,
                            start,
                            max_ops: NZU64!(16),
                        },
                        Request::Operations {
                            size,
                            start,
                            max_ops: NZU64!(u64::MAX),
                        },
                    ];
                    for request in shapes {
                        let (response_tx, response_rx) = oneshot::channel();
                        actor.handle_produce(request, response_tx);
                        if !actor.serves.is_empty() {
                            actor.serves.next_completed().await;
                        }
                        served += usize::from(response_rx.await.is_ok());
                        requests += 1;
                    }
                }
            }
            assert!(served > 0 && served < requests);
        });
    }

    #[test]
    fn concurrent_serves_preserve_actor_progress() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Distinct request types keep the two reads from being coalesced.
            const PREFIX: &str = "concurrent_serves_live";
            let pair_context = context.child(PREFIX);
            let mut pair = spawn_live_pair(&pair_context, PREFIX).await;
            let size = pair.databases[0].db.read().await.bounds().end;
            let request_1 = test_request_at(size);
            let request_2 = Request::Boundary {
                size,
                start: Location::new(0),
            };
            let expected_1 = expected_payload(&pair.databases[0], request_1).await;
            let expected_2 = expected_payload(&pair.databases[1], request_2).await;
            let peer_expected = expected_payload(&pair.databases[1], request_1).await;

            // Keep one peer's database unavailable while the other peer requests its data, until
            // that request enters the blocked source.
            let guard = pair.databases[0].db.write().await;
            let entered = pair.databases[0].next_serve();
            let blocked_1 = pair.mailboxes[1].serve(request_1);
            futures::pin_mut!(blocked_1);
            select! {
                _ = blocked_1.as_mut() => panic!("the serve must wait for the blocked source"),
                entered = entered => entered.expect("the serve must enter the blocked source"),
            }

            // The busy actor must still fetch data from the other peer.
            let (response, feedback) = select! {
                result = pair.mailboxes[0].serve(request_1) => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("busy serve blocked an unrelated local fetch");
                },
            };
            assert_operations_response(&response, request_1, &peer_expected);
            feedback.unwrap().accept();

            // A newly published source can serve a second request while the first read waits.
            pair.publishers[0].publish(Height::zero(), pair.databases[1].clone());
            let response_2 = select! {
                result = pair.mailboxes[1].serve(request_2) => Some(result),
                _ = context.sleep(Duration::from_secs(1)) => None,
            };
            let first_pending = blocked_1.as_mut().now_or_never().is_none();

            // Restore access before asserting. The first read must use its original database.
            drop(guard);
            let (response_2, feedback) = response_2
                .expect("a pending read blocked another serve")
                .unwrap();
            assert!(first_pending);
            assert_eq!(response_2.encode(), expected_2);
            feedback.unwrap().accept();
            let (response_1, feedback) = select! {
                result = blocked_1 => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => panic!("first serve did not resume"),
            };
            assert_operations_response(&response_1, request_1, &expected_1);
            feedback.unwrap().accept();

            // Both actor trees must release their work on shutdown.
            shutdown_actors(&context, PREFIX, pair.handles).await;
        });
    }

    #[test]
    fn coalesced_same_key_live_calls_complete() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            const PREFIX: &str = "coalesced_same_key_live";
            let pair_context = context.child(PREFIX);
            let pair = spawn_live_pair(&pair_context, PREFIX).await;
            let size = pair.databases[1].db.read().await.bounds().end;
            let request = test_request_at(size);
            let expected = expected_payload(&pair.databases[1], request).await;

            // Both callers register independently while the resolver coalesces their key.
            let (first, delayed) = futures::future::join(
                pair.mailboxes[0].serve(request),
                pair.mailboxes[0].serve(request),
            )
            .await;
            let (first, first_feedback) = first.unwrap();
            let (delayed, delayed_feedback) = delayed.unwrap();
            assert_operations_response(&first, request, &expected);
            assert_operations_response(&delayed, request, &expected);
            first_feedback.unwrap().accept();
            delayed_feedback.unwrap().accept();
            assert_eq!(pair.metrics[0].fetch_requests.get(), 2);
            shutdown_actors(&context, PREFIX, pair.handles).await;
        });
    }

    #[test]
    fn pending_feedback_allows_fetches_serves_and_cancellation() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            const PREFIX: &str = "pending_feedback_live";
            let pair_context = context.child(PREFIX);
            let pair = spawn_live_pair(&pair_context, PREFIX).await;
            let size = pair.databases[0].db.read().await.bounds().end;
            let request = test_request_at(size);
            let boundary = Request::Boundary {
                size,
                start: Location::new(0),
            };
            let expected = expected_payload(&pair.databases[0], request).await;
            let expected_boundary = expected_payload(&pair.databases[1], boundary).await;
            let (response, pending) = pair.mailboxes[0].serve(request).await.unwrap();
            assert_operations_response(&response, request, &expected);

            // An undecided response must not block another fetch or an incoming peer read.
            let (response, feedback) = select! {
                result = pair.mailboxes[0].serve(boundary) => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("pending verdict blocked another fetch");
                },
            };
            assert_eq!(response.encode(), expected_boundary);
            feedback.unwrap().accept();
            let (response, feedback) = select! {
                result = pair.mailboxes[1].serve(request) => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("pending verdict blocked an incoming peer read");
                },
            };
            assert_operations_response(&response, request, &expected);
            feedback.unwrap().accept();

            // Closing the undecided receipt cancels it without waiting for a verdict.
            drop(pending);
            wait_for_no_pending(&context, &pair.metrics[0]).await;
            let (response, feedback) = select! {
                result = pair.mailboxes[0].serve(request) => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("canceled verdict blocked a replacement fetch");
                },
            };
            assert_operations_response(&response, request, &expected);
            let feedback = feedback.unwrap();

            // Shutdown must release both a held receipt and a fetch waiting on peer storage.
            let guard = pair.databases[1].db.write().await;
            let mut waiting = Box::pin(pair.mailboxes[0].serve(boundary));
            assert!(futures::poll!(waiting.as_mut()).is_pending());
            wait_for_fetches(&context, &pair.metrics[0], 4).await;
            shutdown_actors(&context, PREFIX, pair.handles).await;
            drop(guard);
            assert!(waiting.await.is_err());
            assert!(feedback.reject().await.is_none());
        });
    }

    #[test]
    fn late_subscriber_receives_cached_response_after_verdict_or_cancellation() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            for accept in [true, false] {
                let prefix = if accept { "late_accept" } else { "late_cancel" };
                let pair_context = context.child(prefix);
                let pair = spawn_live_pair(&pair_context, prefix).await;
                let size = pair.databases[1].db.read().await.bounds().end;
                let request = test_request_at(size);
                let expected = expected_payload(&pair.databases[1], request).await;
                let (_, first) = pair.mailboxes[0].serve(request).await.unwrap();
                let mut late = Box::pin(pair.mailboxes[0].serve(request));
                assert!(futures::poll!(late.as_mut()).is_pending());

                // A later distinct request completes only after the resolver admits
                // the late subscriber. Glue admission alone would not establish this order.
                let (_, fence) = pair.mailboxes[0]
                    .serve(Request::Boundary {
                        size,
                        start: Location::new(0),
                    })
                    .await
                    .unwrap();
                fence.unwrap().accept();
                assert!(late.as_mut().now_or_never().is_none());

                // With the peer database locked, only the resolver's cached bytes can finish
                // the late call. Restore the database before asserting the bounded result.
                let guard = pair.databases[1].db.write().await;
                if accept {
                    first.unwrap().accept();
                } else {
                    drop(first);
                }
                let result = select! {
                    result = late => Some(result),
                    _ = context.sleep(Duration::from_secs(1)) => None,
                };
                drop(guard);
                let (response, feedback) = result
                    .expect("late subscriber did not receive the cached response")
                    .unwrap();
                assert_operations_response(&response, request, &expected);
                feedback.unwrap().accept();
                wait_for_no_pending(&context, &pair.metrics[0]).await;
                shutdown_actors(&context, prefix, pair.handles).await;
            }
        });
    }

    #[test]
    fn multiple_batches_sync_through_live_mailbox() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            const PREFIX: &str = "multiple_batches_live";
            let pair_context = context.child(PREFIX);
            let client = init_db(pair_context.child("client"), "multiple-batches-client").await;
            let database = TestDb::init(
                pair_context.child("source"),
                db_config("multiple-batches-source"),
                None,
            )
            .await
            .unwrap();
            let mut batch = database.new_batch();
            for index in 0u64..16 {
                let key = Sha256::hash(&[b"key", &index.to_be_bytes()]);
                let value = Sha256::hash(&[b"value", &index.to_be_bytes()]);
                batch = batch.write(key, Some(value));
            }
            let batch = batch.merkleize(&database).await.unwrap();
            let database = database.apply_batch(batch).await.unwrap();
            let bounds = database.bounds();
            let target = sync::Target {
                root: database.root(),
                range: bounds.clone().try_into().unwrap(),
            };
            let pair = spawn_connected_pair(
                &pair_context,
                [client, GatedSource::new("source", database)],
                (),
                TestOp::SIZE,
            )
            .await;

            // Small fetch and apply batches exercise repeated source polling between journal
            // writes, with several candidate responses allowed to wait in parallel.
            let synced: TestDb = select! {
                result = sync::sync(sync::Config {
                    context: pair_context.child("destination"),
                    source: pair.mailboxes[0].clone(),
                    target: target.clone(),
                    max_outstanding_requests: NZUsize!(4),
                    fetch_batch_size: NZU64!(2),
                    apply_batch_size: NZU64!(1),
                    db_config: db_config("multiple-batches-destination"),
                    update_rx: None,
                    finish_rx: None,
                    reached_target_tx: None,
                }) => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("multi-batch sync stopped making progress");
                },
            };
            assert_eq!(synced.root(), target.root);
            assert_eq!(synced.bounds(), bounds);
            assert!(pair.metrics[0].fetch_requests.get() > 4);
            wait_for_no_pending(&context, &pair.metrics[0]).await;
            shutdown_actors(&context, PREFIX, pair.handles).await;
        });
    }

    #[test]
    fn variable_operation_bound_covers_widest_operations() {
        let bound = max_variable_operation_size(MAX_VALUE_SIZE);
        let cfg = variable_codec_config(MAX_VALUE_SIZE);
        let value = Bytes::from(vec![42; MAX_VALUE_SIZE]);
        let key = VariableKey::new([1; 32]);

        // The widest operation of each variant decodes and stays within the bound.
        for op in [
            VariableOp::Set(key.clone(), value.clone()),
            VariableOp::Commit(Some(value), mmr::Family::MAX_LEAVES),
        ] {
            let encoded = op.encode();
            assert!(encoded.len() <= bound, "{} > {bound}", encoded.len());
            assert_eq!(VariableOp::decode_cfg(encoded, &cfg).unwrap(), op);
        }

        // One more value byte exceeds the configured limit.
        let value = Bytes::from(vec![42; MAX_VALUE_SIZE + 1]);
        for op in [
            VariableOp::Set(key, value.clone()),
            VariableOp::Commit(Some(value), mmr::Family::MAX_LEAVES),
        ] {
            assert!(VariableOp::decode_cfg(op.encode(), &cfg).is_err());
        }
    }

    #[test]
    fn variable_operations_sync_through_live_mailbox() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            const PREFIX: &str = "variable_live";
            let pair_context = context.child(PREFIX);
            let entries = [
                (
                    VariableKey::new([1; 32]),
                    Bytes::from(vec![42; MAX_VALUE_SIZE]),
                ),
                (VariableKey::new([2; 32]), Bytes::from_static(b"short")),
                (VariableKey::new([3; 32]), Bytes::new()),
            ];
            let metadata = Bytes::from(vec![7; MAX_VALUE_SIZE]);
            let source = init_variable_db(
                pair_context.child("source"),
                "variable-source",
                MAX_VALUE_SIZE,
                &entries,
                Some(metadata.clone()),
            )
            .await;
            let target = sync::Target {
                root: source.root(),
                range: (source.sync_boundary()..source.bounds().end)
                    .try_into()
                    .unwrap(),
            };
            let client = init_variable_db(
                pair_context.child("client"),
                "variable-client",
                MAX_VALUE_SIZE,
                &[],
                None,
            )
            .await;
            let pair = spawn_connected_pair(
                &pair_context,
                [
                    GatedSource::new("client", client),
                    GatedSource::new("source", source),
                ],
                variable_codec_config(MAX_VALUE_SIZE),
                max_variable_operation_size(MAX_VALUE_SIZE),
            )
            .await;

            // The final commit carries the widest metadata over the wire.
            let synced: VariableDb = select! {
                result = sync::sync(sync::Config {
                    context: pair_context.child("destination"),
                    source: pair.mailboxes[0].clone(),
                    target: target.clone(),
                    max_outstanding_requests: NZUsize!(4),
                    fetch_batch_size: NZU64!(2),
                    apply_batch_size: NZU64!(1),
                    db_config: variable_db_config("variable-destination", MAX_VALUE_SIZE),
                    update_rx: None,
                    finish_rx: None,
                    reached_target_tx: None,
                }) => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("variable sync stopped making progress");
                },
            };
            assert_eq!(synced.root(), target.root);
            assert_eq!(synced.bounds(), target.range.start()..target.range.end());
            assert_eq!(synced.get_metadata().await.unwrap(), Some(metadata));
            for (key, value) in entries {
                assert_eq!(synced.get(&key).await.unwrap(), Some(value));
            }
            wait_for_no_pending(&context, &pair.metrics[0]).await;
            shutdown_actors(&context, PREFIX, pair.handles).await;
        });
    }

    #[test]
    fn variable_operation_over_limit_blocks_peer() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            const PREFIX: &str = "variable_over_limit";
            let pair_context = context.child(PREFIX);

            // The source's database admits a value one byte wider than the network decodes.
            let source = init_variable_db(
                pair_context.child("source"),
                "over-limit-source",
                MAX_VALUE_SIZE + 1,
                &[(
                    VariableKey::new([1; 32]),
                    Bytes::from(vec![42; MAX_VALUE_SIZE + 1]),
                )],
                None,
            )
            .await;
            let request = Request::Operations {
                size: source.bounds().end,
                start: Location::new(0),
                max_ops: NZU64!(2),
            };
            let client = init_variable_db(
                pair_context.child("client"),
                "over-limit-client",
                MAX_VALUE_SIZE,
                &[],
                None,
            )
            .await;
            let pair = spawn_connected_pair(
                &pair_context,
                [
                    GatedSource::new("client", client),
                    GatedSource::new("source", source),
                ],
                variable_codec_config(MAX_VALUE_SIZE),
                max_variable_operation_size(MAX_VALUE_SIZE + 1),
            )
            .await;

            // The over-limit response fails to decode, so the client blocks its sender and never
            // completes the fetch.
            let mut fetch = Box::pin(pair.mailboxes[0].serve(request));
            select! {
                _ = &mut fetch => panic!("over-limit response was accepted"),
                _ = async {
                    while pair.oracle.blocked().await.unwrap().is_empty() {
                        context.sleep(Duration::from_millis(10)).await;
                    }
                } => {},
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("over-limit sender was not blocked");
                },
            }
            assert_eq!(
                pair.oracle.blocked().await.unwrap(),
                vec![(pair.peers[0].clone(), pair.peers[1].clone())]
            );
            drop(fetch);
            wait_for_no_pending(&context, &pair.metrics[0]).await;
            shutdown_actors(&context, PREFIX, pair.handles).await;
        });
    }

    #[test]
    fn invalid_peer_retries_same_qmdb_source_registration() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            const PREFIX: &str = "invalid_peer_same_registration";
            let test_context = context.child(PREFIX);
            let mut peers = [1, 2, 3].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
            peers.sort();
            let bad = peers[0].clone();
            let good = peers[1].clone();
            let client = peers[2].clone();

            // Only the invalid peer can answer the first fetch.
            let (network, oracle) = Network::new_with_peers(
                test_context.child("network"),
                commonware_p2p::simulated::Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                [bad.clone(), client.clone()],
            )
            .await;
            network.start();
            for peer in [&bad, &good] {
                let link = Link {
                    latency: Duration::from_millis(1),
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                };
                oracle
                    .add_link(client.clone(), peer.clone(), link.clone())
                    .await
                    .unwrap();
                oracle
                    .add_link(peer.clone(), client.clone(), link)
                    .await
                    .unwrap();
            }

            let bad_db = init_seeded_db(test_context.child("bad_db"), "f7-bad").await;
            let good_db = init_seeded_db(test_context.child("good_db"), "f7-good").await;
            let target = {
                let bad_db = bad_db.db.read().await;
                let good_db = good_db.db.read().await;
                assert_eq!(bad_db.bounds(), good_db.bounds());
                assert_ne!(bad_db.root(), good_db.root());
                sync::Target {
                    root: good_db.root(),
                    range: good_db.bounds().try_into().unwrap(),
                }
            };

            let mut manager = oracle.manager();
            let mut handles = Vec::new();
            let mut publishers = Vec::new();
            for (label, peer, database) in [
                ("actor_0", bad.clone(), bad_db),
                ("actor_1", good.clone(), good_db),
            ] {
                let control = oracle.control(peer.clone());
                let net = control
                    .register(0, Quota::per_second(NZU32!(1_000)))
                    .await
                    .unwrap();
                let publication_context = test_context.child(label).child("publication");
                let (mut publisher, subscriber) = Publisher::new(&publication_context);
                publisher.publish(Height::zero(), database);
                publishers.push(publisher);
                let (actor, _mailbox) = Actor::<_, _, _, _, mmr::Family, _, _>::new(
                    test_context.child(label),
                    Config {
                        peer_provider: manager.clone(),
                        blocker: control,
                        operation_codec_config: (),
                        mailbox_size: NZUsize!(16),
                        me: Some(peer),
                        fetch_timeout: NZDuration!(Duration::from_secs(2)),
                        fetch_retry_delay: Duration::from_millis(50),
                        max_serve_ops: NZU64!(16),
                        priority_requests: false,
                        priority_responses: false,
                    },
                    subscriber,
                );
                handles.push(actor.start(net));
            }

            let mut control = oracle.control(client.clone());
            let mut blocked = control.blocked();
            let net = control
                .register(0, Quota::per_second(NZU32!(1_000)))
                .await
                .unwrap();
            let publication_context = test_context.child("client_publication");
            let (_publisher, subscriber) = Publisher::<GatedSource>::new(&publication_context);
            let (actor, mailbox) = Actor::<_, _, _, _, mmr::Family, _, _>::new(
                test_context.child("actor_2"),
                Config {
                    peer_provider: manager.clone(),
                    blocker: control,
                    operation_codec_config: (),
                    mailbox_size: NZUsize!(16),
                    me: Some(client.clone()),
                    fetch_timeout: NZDuration!(Duration::from_secs(2)),
                    fetch_retry_delay: Duration::from_millis(50),
                    max_serve_ops: NZU64!(16),
                    priority_requests: false,
                    priority_responses: false,
                },
                subscriber,
            );
            let metrics = actor.metrics.clone();
            handles.push(actor.start(net));

            // Admit the good peer only after the client rejects the bad proof.
            let admit_good = async {
                while blocked.recv().await.unwrap().position(&bad).is_none() {}
                assert_eq!(manager.track(1, Set::from_iter_dedup(peers)), Feedback::Ok);
            };
            let sync = sync::sync(sync::Config {
                context: test_context.child("destination"),
                source: mailbox,
                target: target.clone(),
                max_outstanding_requests: NZUsize!(1),
                fetch_batch_size: NZU64!(16),
                apply_batch_size: NZU64!(16),
                db_config: db_config("f7-destination"),
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            });

            // A retry must reuse the pending request before its original timeout.
            let synced: TestDb = select! {
                (result, ()) = future::join(sync, admit_good) => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("sync waited for the rejected peer's full request timeout");
                },
            };
            assert_eq!(synced.root(), target.root);
            assert_eq!(oracle.blocked().await.unwrap(), vec![(client, bad)]);
            assert_eq!(metrics.fetch_requests.get(), 1);
            wait_for_no_pending(&context, &metrics).await;
            assert_eq!(metrics.pending_requests.get(), 0);
            shutdown_actors(&context, PREFIX, handles).await;
        });
    }
}
