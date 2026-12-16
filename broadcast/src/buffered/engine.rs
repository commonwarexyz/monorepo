use super::{Config, Mailbox, Message, metrics};
use commonware_actor::mailbox;
use commonware_codec::{Buf, Codec, Error as CodecError, Read};
use commonware_cryptography::{Digested, Digestible};
use commonware_macros::select_loop;
use commonware_p2p::{
    Blocker, Provider, Receiver, Recipients, Sender,
    utils::codec::{WrappedBackgroundReceiver, WrappedSender},
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell,
    telemetry::metrics::{GaugeExt, status::Status},
};
use commonware_utils::{
    Array,
    channel::{fallible::OneshotExt, oneshot},
    ordered::Set,
};
use std::collections::{BTreeMap, VecDeque, btree_map::Entry};
use tracing::{debug, error, trace};

/// Decodes `M` and computes its digest inside the background decode worker so the engine's
/// select loop never stalls awaiting a second strategy job per inbound message.
struct DecodedDigested<M: Digestible>(Digested<M>);

impl<M: Digestible + Read> Read for DecodedDigested<M> {
    type Cfg = M::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let msg = M::read_cfg(buf, cfg)?;
        let digest = msg.digest();
        Ok(Self(Digested::precomputed(msg, digest)))
    }
}

/// A responder waiting for a message.
struct Waiter<M: Digestible> {
    /// The responder to send the message to.
    responder: oneshot::Sender<Digested<M>>,
}

/// A cached message and the number of peer deques containing its digest.
struct Cached<M> {
    /// The cached message.
    message: M,
    /// The number of peer deques holding this digest.
    references: usize,
}

/// Result of buffering an incoming or locally sent digest (inserted, duplicate, or ineligible).
enum InsertMessageResult {
    Inserted,
    Duplicate,
    Ineligible,
}

/// Instance of the main engine for the module.
///
/// It is responsible for:
/// - Broadcasting messages to the network
/// - Receiving messages from the network
/// - Storing messages in the cache
/// - Responding to requests from the application
pub struct Engine<E, N, M, D, B, T>
where
    E: Clock + Spawner + Metrics,
    N: Array,
    M: Digestible + Codec,
    D: Provider<Name = N>,
    B: Blocker<Name = N>,
    T: Strategy,
{
    ////////////////////////////////////////
    // Interfaces
    ////////////////////////////////////////
    context: ContextCell<E>,

    ////////////////////////////////////////
    // Configuration
    ////////////////////////////////////////
    /// My peer name
    name: N,

    /// Whether messages are sent as priority
    priority: bool,

    /// Number of messages to cache per peer
    deque_size: usize,

    /// Configuration for decoding messages
    codec_config: M::Cfg,

    /// Blocks peers whose messages fail to decode.
    blocker: B,

    /// Strategy for decoding inbound messages and computing their digests.
    strategy: T,

    ////////////////////////////////////////
    // Messaging
    ////////////////////////////////////////
    /// The mailbox for receiving messages.
    mailbox_receiver: mailbox::Receiver<Message<N, M>>,

    /// Pending requests from the application.
    waiters: BTreeMap<M::Digest, Vec<Waiter<M>>>,

    /// Provider for peer set changes.
    peer_provider: D,

    ////////////////////////////////////////
    // Cache
    ////////////////////////////////////////
    /// All cached messages by digest, each stored once however many peers sent it.
    items: BTreeMap<M::Digest, Cached<Digested<M>>>,

    /// A LRU cache of the latest received digests from each peer.
    ///
    /// This is used to limit the number of digests stored per peer.
    /// At most `deque_size` digests are stored per peer. This value is expected to be small, so
    /// membership checks are done in linear time.
    deques: BTreeMap<N, VecDeque<M::Digest>>,

    /// Primary peers of every tracked peer set, allowed to keep buffered messages resident.
    primary_peers: Set<N>,

    ////////////////////////////////////////
    // Metrics
    ////////////////////////////////////////
    /// Metrics
    metrics: metrics::Metrics<N>,
}

impl<E, N, M, D, B, T> Engine<E, N, M, D, B, T>
where
    E: Clock + Spawner + Metrics,
    N: Array,
    M: Digestible + Codec,
    D: Provider<Name = N>,
    B: Blocker<Name = N>,
    T: Strategy,
{
    /// Creates a new engine with the given context and configuration.
    /// Returns the engine and a mailbox for sending messages to the engine.
    pub fn new(context: E, cfg: Config<N, M::Cfg, D, B, T>) -> (Self, Mailbox<N, M>) {
        let (mailbox_sender, mailbox_receiver) =
            mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        let mailbox = Mailbox::<N, M>::new(mailbox_sender);

        let metrics = metrics::Metrics::init(&context);

        let result = Self {
            context: ContextCell::new(context),
            name: cfg.name,
            priority: cfg.priority,
            deque_size: cfg.deque_size,
            codec_config: cfg.codec_config,
            blocker: cfg.blocker,
            strategy: cfg.strategy,
            mailbox_receiver,
            waiters: BTreeMap::new(),
            deques: BTreeMap::new(),
            items: BTreeMap::new(),
            primary_peers: Set::default(),
            peer_provider: cfg.peer_provider,
            metrics,
        };

        (result, mailbox)
    }

    /// Starts the engine with the given network.
    pub fn start(
        mut self,
        network: (impl Sender<Name = N>, impl Receiver<Name = N>),
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(network))
    }

    /// Inner run loop called by `start`.
    async fn run(mut self, network: (impl Sender<Name = N>, impl Receiver<Name = N>)) {
        let mut sender = WrappedSender::<_, M>::new(network.0);
        let (ingress, mut receiver) =
            WrappedBackgroundReceiver::<_, N, B, _, DecodedDigested<M>, T>::new(
                self.context.child("ingress"),
                network.1,
                self.codec_config.clone(),
                self.blocker.clone(),
                self.strategy.clone(),
            );
        ingress.start();
        let mut peer_set_subscription = self.peer_provider.subscribe().await;

        select_loop! {
            self.context,
            on_start => {
                // Cleanup waiters
                self.cleanup_waiters();
                let _ = self.metrics.waiters.try_set(self.waiters.len());
            },
            on_stopped => {
                debug!("shutdown");
            },
            // Handle peer set subscription messages
            Some(update) = peer_set_subscription.recv() else {
                debug!("peer set subscription closed");
                break;
            } => {
                // Evict by the tracked primary sets; see buffered module docs.
                self.update_primary_peers(update.all.primary);
            },
            // Handle mailbox messages
            Some(msg) = self.mailbox_receiver.recv() else {
                error!("mailbox receiver failed");
                break;
            } => match msg {
                Message::Broadcast {
                    recipients,
                    message,
                } => {
                    trace!("mailbox: broadcast");
                    self.handle_broadcast(&mut sender, recipients, message);
                }
                Message::Subscribe { digest, responder } => {
                    trace!("mailbox: subscribe");
                    self.handle_subscribe(digest, responder);
                }
                Message::Get { digest, responder } => {
                    trace!("mailbox: get");
                    self.handle_get(digest, responder);
                }
            },
            // Handle messages decoded and digested by the background receiver
            Some((peer, DecodedDigested(msg))) = receiver.recv() else {
                error!("ingress receiver closed");
                break;
            } => {
                trace!(?peer, "network");
                self.metrics.peer.get_or_create_by(&peer).inc();
                self.handle_network(peer, msg);
            },
        }
    }

    ////////////////////////////////////////
    // Handling
    ////////////////////////////////////////

    /// Handles a `broadcast` request from the application.
    fn handle_broadcast<Sr: Sender<Name = N>>(
        &mut self,
        sender: &mut WrappedSender<Sr, M>,
        recipients: Recipients<N>,
        msg: Digested<M>,
    ) {
        // Store the message, continue even if it was already stored
        let _ = self.insert_message(self.name.clone(), &msg);

        // Broadcast the message to the network
        sender.send_ref(recipients, msg.inner(), self.priority);
    }

    /// Handles a `subscribe` request from the application.
    ///
    /// If the message is already in the cache, the responder is immediately sent the message.
    /// Otherwise, the responder is stored in the waiters list.
    fn handle_subscribe(&mut self, digest: M::Digest, responder: oneshot::Sender<Digested<M>>) {
        // Check if the message is already in the cache
        if let Some(item) = self.items.get(&digest).map(|item| item.message.clone()) {
            self.respond_subscribe(responder, item);
            return;
        }

        // Store the responder
        self.waiters
            .entry(digest)
            .or_default()
            .push(Waiter { responder });
    }

    /// Handles a `get` request from the application.
    fn handle_get(&mut self, digest: M::Digest, responder: oneshot::Sender<Option<Digested<M>>>) {
        let item = self.items.get(&digest).map(|item| item.message.clone());
        self.respond_get(responder, item);
    }

    /// Handles a message that was decoded and digested by the background receiver.
    fn handle_network(&mut self, peer: N, msg: Digested<M>) {
        match self.insert_message(peer.clone(), &msg) {
            InsertMessageResult::Inserted => {
                self.metrics.receive.inc(Status::Success);
            }
            InsertMessageResult::Duplicate => {
                debug!(?peer, "message already stored");
                self.metrics.receive.inc(Status::Dropped);
            }
            InsertMessageResult::Ineligible => {
                debug!(
                    ?peer,
                    "message from peer outside tracked primary sets not cached"
                );
                self.metrics.receive.inc(Status::Dropped);
            }
        }
    }

    ////////////////////////////////////////
    // Cache Management
    ////////////////////////////////////////

    /// Inserts a message into the cache.
    ///
    /// Waiters are notified even when a sender is not eligible to keep a
    /// buffered cache entry resident.
    fn insert_message(&mut self, peer: N, msg: &Digested<M>) -> InsertMessageResult {
        let digest = msg.digest();
        if let Some(waiters) = self.waiters.remove(&digest) {
            self.respond_waiters(waiters, msg);
        }

        // Only primary peers of a tracked peer set may buffer
        if self.primary_peers.position(&peer).is_none() {
            return InsertMessageResult::Ineligible;
        }

        // Get the relevant deque for the peer
        let deque = self
            .deques
            .entry(peer)
            .or_insert_with(|| VecDeque::with_capacity(self.deque_size + 1));

        // If the message is already in the deque, move it to the front and return early
        if let Some(i) = deque.iter().position(|d| *d == digest) {
            if i != 0 {
                let v = deque.remove(i).unwrap(); // Must exist
                deque.push_front(v);
            }
            return InsertMessageResult::Duplicate;
        };

        // Insert the digest into the peer cache. Its first reference caches the message, and later
        // references only increment the count.
        deque.push_front(digest);
        self.items
            .entry(digest)
            .and_modify(|item| {
                item.references = item.references.checked_add(1).unwrap();
            })
            .or_insert_with(|| Cached {
                message: msg.clone(),
                references: 1,
            });

        // If the cache is full...
        if deque.len() > self.deque_size {
            // Remove the oldest digest from the peer cache and release its reference
            let stale = deque.pop_back().unwrap();
            decrement_digest_refcount(&mut self.items, stale);
        }

        InsertMessageResult::Inserted
    }

    fn update_primary_peers(&mut self, peers: Set<N>) {
        for (peer, deque) in self
            .deques
            .extract_if(.., |peer, _| peers.position(peer).is_none())
        {
            debug!(?peer, digests = deque.len(), "evicting disconnected peer");
            for digest in deque {
                decrement_digest_refcount(&mut self.items, digest);
            }
        }
        self.primary_peers = peers;
    }

    ////////////////////////////////////////
    // Utilities
    ////////////////////////////////////////

    /// Remove all waiters that have dropped receivers.
    fn cleanup_waiters(&mut self) {
        self.waiters.retain(|_, waiters| {
            let initial_len = waiters.len();
            waiters.retain(|waiter| !waiter.responder.is_closed());
            let dropped_count = initial_len - waiters.len();

            // Increment metrics for each dropped waiter
            for _ in 0..dropped_count {
                self.metrics.get.inc(Status::Dropped);
            }

            !waiters.is_empty()
        });
    }

    /// Respond to a waiter with a message.
    /// Increments the appropriate metric based on the result.
    fn respond_subscribe(&mut self, responder: oneshot::Sender<Digested<M>>, msg: Digested<M>) {
        self.metrics.subscribe.inc(if responder.send_lossy(msg) {
            Status::Success
        } else {
            Status::Dropped
        });
    }

    fn respond_waiters(&mut self, waiters: Vec<Waiter<M>>, msg: &Digested<M>) {
        for waiter in waiters {
            self.respond_subscribe(waiter.responder, msg.clone());
        }
    }

    /// Respond to a get request.
    /// Increments the appropriate metric based on the result.
    fn respond_get(
        &mut self,
        responder: oneshot::Sender<Option<Digested<M>>>,
        msg: Option<Digested<M>>,
    ) {
        let found = msg.is_some();
        self.metrics.get.inc(if responder.send_lossy(msg) {
            if found {
                Status::Success
            } else {
                Status::Failure
            }
        } else {
            Status::Dropped
        });
    }
}

/// Decrement a digest refcount and evict it from cache when no references remain.
fn decrement_digest_refcount<D: Ord, M>(items: &mut BTreeMap<D, Cached<M>>, digest: D) {
    let Entry::Occupied(mut entry) = items.entry(digest) else {
        panic!("cached item must exist");
    };
    let count = &mut entry.get_mut().references;
    *count = count.checked_sub(1).expect("count must be > 0");
    if *count == 0 {
        entry.remove();
    }
}
