use super::{Error, Receiver, Sender};
use crate::{
    Address, AddressableTrackedPeers, BlockedSubscription, Channel, PeerSetSubscription,
    Recipients, TrackedPeers,
};
use commonware_actor::Feedback;
use commonware_cryptography::PublicKey;
use commonware_runtime::{Clock, IoBuf, Quota};
use commonware_utils::{
    NZUsize, Probability,
    channel::{fallible::FallibleExt, mpsc, oneshot, ring},
    ordered::{Map, Set},
};
use rand_distr::Normal;
use std::{num::NonZeroUsize, time::Duration};

pub enum Message<P: PublicKey, E: Clock> {
    Register {
        channel: Channel,
        public_key: P,
        quota: Quota,
        #[allow(clippy::type_complexity)]
        result: oneshot::Sender<Result<(Sender<P, E>, Receiver<P>), Error>>,
    },
    Send {
        channel: Channel,
        origin: P,
        recipients: Recipients<P>,
        message: IoBuf,
        priority: bool,
    },
    Track {
        owner: Option<P>,
        id: u64,
        peers: TrackedPeers<P>,
    },
    ResetPeerSets {
        owner: P,
    },
    PeerSet {
        owner: Option<P>,
        id: u64,
        response: oneshot::Sender<Option<TrackedPeers<P>>>,
    },
    Subscribe {
        owner: Option<P>,
        response: oneshot::Sender<PeerSetSubscription<P>>,
    },
    SubscribePeers {
        exclude: P,
        sender: ring::Sender<Vec<P>>,
    },
    LimitBandwidth {
        public_key: P,
        egress_cap: Option<usize>,
        ingress_cap: Option<usize>,
        result: oneshot::Sender<()>,
    },
    LimitBacklog {
        public_key: P,
        messages: Option<NonZeroUsize>,
        result: oneshot::Sender<()>,
    },
    AddLink {
        sender: P,
        receiver: P,
        sampler: Normal<f64>,
        success_rate: Probability,
        result: oneshot::Sender<Result<(), Error>>,
    },
    UpdateLink {
        sender: P,
        receiver: P,
        sampler: Normal<f64>,
        success_rate: Probability,
        result: oneshot::Sender<Result<(), Error>>,
    },
    RemoveLink {
        sender: P,
        receiver: P,
        result: oneshot::Sender<Result<(), Error>>,
    },
    Block {
        /// The public key of the peer sending the block request.
        from: P,
        /// The public key of the peer to block.
        to: P,
    },
    Unblock {
        /// The public key of the peer lifting the block.
        from: P,
        /// The public key of the peer to unblock.
        to: P,
        /// One-shot channel to confirm the block was lifted.
        result: oneshot::Sender<Result<(), Error>>,
    },
    Blocked {
        result: oneshot::Sender<Result<Vec<(P, P)>, Error>>,
    },
    SubscribeBlocked {
        /// The public key of the peer whose blocked set is subscribed to.
        from: P,
        sender: ring::Sender<Set<P>>,
    },
}

impl<P: PublicKey, E: Clock> std::fmt::Debug for Message<P, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Register { .. } => f.debug_struct("Register").finish_non_exhaustive(),
            Self::Send { .. } => f.debug_struct("Send").finish_non_exhaustive(),
            Self::Track { owner, id, .. } => f
                .debug_struct("Track")
                .field("owner", owner)
                .field("id", id)
                .finish_non_exhaustive(),
            Self::ResetPeerSets { owner } => f
                .debug_struct("ResetPeerSets")
                .field("owner", owner)
                .finish(),
            Self::PeerSet { owner, id, .. } => f
                .debug_struct("PeerSet")
                .field("owner", owner)
                .field("id", id)
                .finish_non_exhaustive(),
            Self::Subscribe { owner, .. } => f
                .debug_struct("Subscribe")
                .field("owner", owner)
                .finish_non_exhaustive(),
            Self::SubscribePeers { exclude, .. } => f
                .debug_struct("SubscribePeers")
                .field("exclude", exclude)
                .finish_non_exhaustive(),
            Self::LimitBandwidth { .. } => f.debug_struct("LimitBandwidth").finish_non_exhaustive(),
            Self::LimitBacklog { .. } => f.debug_struct("LimitBacklog").finish_non_exhaustive(),
            Self::AddLink { .. } => f.debug_struct("AddLink").finish_non_exhaustive(),
            Self::UpdateLink { .. } => f.debug_struct("UpdateLink").finish_non_exhaustive(),
            Self::RemoveLink { .. } => f.debug_struct("RemoveLink").finish_non_exhaustive(),
            Self::Block { from, to } => f
                .debug_struct("Block")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::Unblock { from, to, .. } => f
                .debug_struct("Unblock")
                .field("from", from)
                .field("to", to)
                .finish_non_exhaustive(),
            Self::Blocked { .. } => f.debug_struct("Blocked").finish_non_exhaustive(),
            Self::SubscribeBlocked { from, .. } => f
                .debug_struct("SubscribeBlocked")
                .field("from", from)
                .finish_non_exhaustive(),
        }
    }
}

fn enqueue<P: PublicKey, E: Clock>(
    sender: &mpsc::UnboundedSender<Message<P, E>>,
    message: Message<P, E>,
) -> Feedback {
    if sender.send_lossy(message) {
        Feedback::Ok
    } else {
        Feedback::Closed
    }
}

async fn request<P, E, R, F>(
    sender: &mpsc::UnboundedSender<Message<P, E>>,
    make_msg: F,
) -> Option<R>
where
    P: PublicKey,
    E: Clock,
    R: Send,
    F: FnOnce(oneshot::Sender<R>) -> Message<P, E> + Send,
{
    sender.request(make_msg).await
}

/// Describes a link from one peer to another.
///
/// Links are unidirectional (and must be set up in both directions
/// for two peers to exchange messages).
///
/// A link carries one message at a time. Among waiting messages, priority messages are sent
/// first, and messages arrive in the order the link carries them. Each message draws its own
/// latency, in whole milliseconds, and is delivered or lost independently. A message waits for
/// any earlier delivered message that arrives later, so jitter can raise the delay of closely
/// spaced messages above `latency`.
#[derive(Clone)]
pub struct Link {
    /// Mean latency for the delivery of a message.
    pub latency: Duration,

    /// Standard deviation of the latency for the delivery of a message.
    pub jitter: Duration,

    /// Probability of a message being delivered successfully. A lost message still takes its
    /// turn on the link and uses the sender's bandwidth, but no later message waits for it to
    /// arrive.
    pub success_rate: Probability,
}

impl Link {
    /// Returns the distribution that message latencies, in milliseconds, are drawn from.
    fn sampler(&self) -> Normal<f64> {
        let latency_ms = self.latency.as_secs_f64() * 1000.0;
        let jitter_ms = self.jitter.as_secs_f64() * 1000.0;
        Normal::new(latency_ms, jitter_ms).unwrap()
    }
}

/// Interface for modifying the simulated network.
///
/// At any point, peers can be added/removed and links
/// between said peers can be modified.
#[derive(Debug)]
pub struct Oracle<P: PublicKey, E: Clock> {
    sender: mpsc::UnboundedSender<Message<P, E>>,
}

impl<P: PublicKey, E: Clock> Clone for Oracle<P, E> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
        }
    }
}

impl<P: PublicKey, E: Clock> Oracle<P, E> {
    /// Create a new instance of the oracle.
    pub(crate) const fn new(sender: mpsc::UnboundedSender<Message<P, E>>) -> Self {
        Self { sender }
    }

    /// Create a new [Control] interface for some peer.
    pub fn control(&self, me: P) -> Control<P, E> {
        Control {
            me,
            sender: self.sender.clone(),
        }
    }

    /// Create a new [Manager] for the network-wide peer sets.
    ///
    /// Useful for mocking [crate::authenticated::discovery].
    pub fn manager(&self) -> Manager<P, E> {
        Manager {
            oracle: self.clone(),
            owner: None,
        }
    }

    /// Create a new [SocketManager] for the network-wide peer sets.
    ///
    /// Useful for mocking [crate::authenticated::lookup].
    pub fn socket_manager(&self) -> SocketManager<P, E> {
        SocketManager {
            oracle: self.clone(),
            owner: None,
        }
    }

    /// Return a list of all blocked peers.
    pub async fn blocked(&self) -> Result<Vec<(P, P)>, Error> {
        request(&self.sender, |result| Message::Blocked { result })
            .await
            .ok_or(Error::NetworkClosed)?
    }

    /// Lift a block that `from` placed on `to`.
    pub async fn unblock(&self, from: P, to: P) -> Result<(), Error> {
        request(&self.sender, |result| Message::Unblock { from, to, result })
            .await
            .ok_or(Error::NetworkClosed)?
    }

    /// Set bandwidth limits for a peer.
    ///
    /// Bandwidth is specified for the peer's egress (upload) and ingress (download)
    /// rates in bytes per second. Use `None` for unlimited bandwidth.
    ///
    /// Bandwidth can be specified before a peer is registered or linked.
    pub async fn limit_bandwidth(
        &self,
        public_key: P,
        egress_cap: Option<usize>,
        ingress_cap: Option<usize>,
    ) -> Result<(), Error> {
        request(&self.sender, move |result| Message::LimitBandwidth {
            public_key,
            egress_cap,
            ingress_cap,
            result,
        })
        .await
        .ok_or(Error::NetworkClosed)
    }

    /// Limit how many messages a peer holds per recipient while they wait to be sent.
    ///
    /// Messages wait while a bandwidth limit keeps an earlier message to that recipient sending.
    /// Only waiting messages count, not the one being sent. Priority and non-priority messages
    /// are counted separately, and a message that finds its queue full is dropped. Lowering the
    /// limit does not drop messages already waiting. Use `None` to remove the limit.
    pub async fn limit_backlog(
        &self,
        public_key: P,
        messages: Option<NonZeroUsize>,
    ) -> Result<(), Error> {
        request(&self.sender, move |result| Message::LimitBacklog {
            public_key,
            messages,
            result,
        })
        .await
        .ok_or(Error::NetworkClosed)
    }

    /// Create a unidirectional link between two peers.
    ///
    /// A pair has at most one link, and adding a second returns [Error::LinkExists]. Use
    /// [Oracle::update_link] to change the settings of a link in place.
    ///
    /// Link can be called before a peer is registered or bandwidth is specified.
    pub async fn add_link(&self, sender: P, receiver: P, config: Link) -> Result<(), Error> {
        // Sanity checks
        if sender == receiver {
            return Err(Error::LinkingSelf);
        }

        let sampler = config.sampler();
        request(&self.sender, move |result| Message::AddLink {
            sender,
            receiver,
            sampler,
            success_rate: config.success_rate,
            result,
        })
        .await
        .ok_or(Error::NetworkClosed)?
    }

    /// Change the latency, jitter and success rate of a unidirectional link between two peers.
    ///
    /// No message is lost and messages keep their order. A message the link has already accepted
    /// keeps the latency and outcome drawn for it, and later messages use the new settings.
    ///
    /// If no link exists, this will return an error.
    pub async fn update_link(&self, sender: P, receiver: P, config: Link) -> Result<(), Error> {
        // Sanity checks
        if sender == receiver {
            return Err(Error::LinkingSelf);
        }

        let sampler = config.sampler();
        request(&self.sender, move |result| Message::UpdateLink {
            sender,
            receiver,
            sampler,
            success_rate: config.success_rate,
            result,
        })
        .await
        .ok_or(Error::NetworkClosed)?
    }

    /// Remove a unidirectional link between two peers.
    ///
    /// Removal ends the link the way a disconnect ends a connection. A message due to arrive by
    /// then still arrives. Every other message the link has accepted is discarded, whether it
    /// waits, is being sent or has been sent, and the bandwidth it was using is released. A link
    /// added for the pair later starts empty.
    ///
    /// If no link exists, this will return an error.
    pub async fn remove_link(&self, sender: P, receiver: P) -> Result<(), Error> {
        // Sanity checks
        if sender == receiver {
            return Err(Error::LinkingSelf);
        }

        request(&self.sender, move |result| Message::RemoveLink {
            sender,
            receiver,
            result,
        })
        .await
        .ok_or(Error::NetworkClosed)?
    }

    /// Set the peers for a given id.
    fn track(&self, owner: Option<P>, id: u64, peers: TrackedPeers<P>) -> Feedback {
        enqueue(&self.sender, Message::Track { owner, id, peers })
    }

    /// Get the primary and secondary peers for a given ID.
    async fn peer_set(&self, owner: Option<P>, id: u64) -> Option<TrackedPeers<P>> {
        request(&self.sender, move |response| Message::PeerSet {
            owner,
            id,
            response,
        })
        .await
        .flatten()
    }

    /// Subscribe to notifications when new peer sets are added.
    async fn subscribe(&self, owner: Option<P>) -> PeerSetSubscription<P> {
        request(&self.sender, |response| Message::Subscribe {
            owner,
            response,
        })
        .await
        .unwrap_or_else(|| {
            let (_, rx) = mpsc::unbounded_channel();
            rx
        })
    }
}

/// Implementation of [crate::Manager] for peers.
///
/// Useful for mocking [crate::authenticated::discovery].
pub struct Manager<P: PublicKey, E: Clock> {
    /// The oracle to send messages to.
    oracle: Oracle<P, E>,

    /// The peer whose own sets this manager tracks, or `None` for the network-wide sets.
    owner: Option<P>,
}

impl<P: PublicKey, E: Clock> std::fmt::Debug for Manager<P, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Manager")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl<P: PublicKey, E: Clock> Clone for Manager<P, E> {
    fn clone(&self) -> Self {
        Self {
            oracle: self.oracle.clone(),
            owner: self.owner.clone(),
        }
    }
}

impl<P: PublicKey, E: Clock> crate::Provider for Manager<P, E> {
    type PublicKey = P;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Self::PublicKey>> {
        self.oracle.peer_set(self.owner.clone(), id).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::PublicKey> {
        self.oracle.subscribe(self.owner.clone()).await
    }
}

impl<P: PublicKey, E: Clock> crate::Manager for Manager<P, E> {
    fn track<R>(&mut self, id: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<Self::PublicKey>> + Send,
    {
        self.oracle.track(self.owner.clone(), id, peers.into())
    }
}

/// Implementation of [crate::AddressableManager] for peers with [Address]es.
///
/// Useful for mocking [crate::authenticated::lookup].
///
/// # Note on [Address]
///
/// Because addresses are never exposed in [crate::simulated],
/// there is nothing to assert submitted data against. We thus consider
/// all addresses to be valid.
pub struct SocketManager<P: PublicKey, E: Clock> {
    /// The oracle to send messages to.
    oracle: Oracle<P, E>,

    /// The peer whose own sets this manager tracks, or `None` for the network-wide sets.
    owner: Option<P>,
}

impl<P: PublicKey, E: Clock> std::fmt::Debug for SocketManager<P, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketManager")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl<P: PublicKey, E: Clock> Clone for SocketManager<P, E> {
    fn clone(&self) -> Self {
        Self {
            oracle: self.oracle.clone(),
            owner: self.owner.clone(),
        }
    }
}

impl<P: PublicKey, E: Clock> crate::Provider for SocketManager<P, E> {
    type PublicKey = P;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Self::PublicKey>> {
        self.oracle.peer_set(self.owner.clone(), id).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<P> {
        self.oracle.subscribe(self.owner.clone()).await
    }
}

impl<P: PublicKey, E: Clock> crate::AddressableManager for SocketManager<P, E> {
    fn track<R>(&mut self, id: u64, peers: R) -> Feedback
    where
        R: Into<AddressableTrackedPeers<Self::PublicKey>> + Send,
    {
        // Ignore all addresses (simulated network doesn't use them)
        let peers = peers.into();
        self.oracle.track(
            self.owner.clone(),
            id,
            TrackedPeers::new(peers.primary.into_keys(), peers.secondary.into_keys()),
        )
    }

    fn overwrite(&mut self, _peers: Map<Self::PublicKey, Address>) -> Feedback {
        // We consider all addresses to be valid, so this is a no-op
        Feedback::Ok
    }
}

/// Individual control interface for a peer in the simulated network.
#[derive(Debug)]
pub struct Control<P: PublicKey, E: Clock> {
    /// The public key of the peer this control interface is for.
    me: P,

    /// Sender for messages to the oracle.
    sender: mpsc::UnboundedSender<Message<P, E>>,
}

impl<P: PublicKey, E: Clock> Clone for Control<P, E> {
    fn clone(&self) -> Self {
        Self {
            me: self.me.clone(),
            sender: self.sender.clone(),
        }
    }
}

impl<P: PublicKey, E: Clock> Control<P, E> {
    /// Register the communication interfaces for the peer over a given [Channel].
    ///
    /// # Rate Limiting
    ///
    /// The `quota` parameter specifies the rate limit for outbound messages to each peer.
    /// Recipients that exceed their rate limit will be skipped when sending.
    ///
    /// # Capacity
    ///
    /// The returned receiver reports the capacity an authenticated network gives the channel, one
    /// `quota` burst for each of the `max_peers_per_set * tracked_peer_sets` identities the tracked
    /// peer sets may hold. The simulator itself queues every delivered message and never drops at
    /// the receiver.
    pub async fn register(
        &self,
        channel: Channel,
        quota: Quota,
    ) -> Result<(Sender<P, E>, Receiver<P>), Error> {
        let public_key = self.me.clone();
        request(&self.sender, move |result| Message::Register {
            channel,
            public_key,
            quota,
            result,
        })
        .await
        .ok_or(Error::NetworkClosed)?
    }

    /// Create a [Manager] that tracks peer sets for this peer alone.
    ///
    /// The manager reports every peer set this peer tracks, including network-wide ones. All
    /// managers for this peer share its sets.
    ///
    /// Useful for mocking [crate::authenticated::discovery].
    pub fn manager(&self) -> Manager<P, E> {
        Manager {
            oracle: Oracle::new(self.sender.clone()),
            owner: Some(self.me.clone()),
        }
    }

    /// Create a [SocketManager] that tracks peer sets for this peer alone.
    ///
    /// See [Self::manager] for the peer sets it reports.
    ///
    /// Useful for mocking [crate::authenticated::lookup].
    pub fn socket_manager(&self) -> SocketManager<P, E> {
        SocketManager {
            oracle: Oracle::new(self.sender.clone()),
            owner: Some(self.me.clone()),
        }
    }

    /// Replace this peer's peer sets with empty ones, as a node's are when it restarts.
    ///
    /// The peer forgets every set it tracks, including the network-wide ones. Subscriptions to the
    /// old sets end, and components holding them stop, so call this only while none of this peer's
    /// components are running.
    pub fn reset_peer_sets(&self) {
        let _ = enqueue(
            &self.sender,
            Message::ResetPeerSets {
                owner: self.me.clone(),
            },
        );
    }
}

impl<P: PublicKey, E: Clock> crate::Blocker for Control<P, E> {
    type PublicKey = P;

    fn block(&mut self, public_key: P) -> Feedback {
        enqueue(
            &self.sender,
            Message::Block {
                from: self.me.clone(),
                to: public_key,
            },
        )
    }

    fn blocked(&mut self) -> BlockedSubscription<P> {
        let (sender, receiver) = ring::channel(NZUsize!(1));
        let _ = enqueue(
            &self.sender,
            Message::SubscribeBlocked {
                from: self.me.clone(),
                sender,
            },
        );
        receiver
    }
}
