use super::{Error, Receiver, Sender};
use crate::{
    Address, AddressedPeerSet, BlockedSubscription, Channel, PeerSet, PeerSetSubscription,
    Recipients, TrackedPeers,
};
use commonware_actor::Feedback;
use commonware_runtime::{Clock, IoBuf, Quota};
use commonware_utils::{
    Array, NZUsize, Probability,
    channel::{fallible::FallibleExt, mpsc, oneshot, ring},
    ordered::{Map, Set},
};
use rand_distr::Normal;
use std::time::Duration;

pub enum Message<N: Array, E: Clock> {
    Register {
        channel: Channel,
        name: N,
        quota: Quota,
        #[allow(clippy::type_complexity)]
        result: oneshot::Sender<Result<(Sender<N, E>, Receiver<N>), Error>>,
    },
    Send {
        channel: Channel,
        origin: N,
        recipients: Recipients<N>,
        message: IoBuf,
        priority: bool,
    },
    Track {
        owner: Option<N>,
        id: u64,
        peers: TrackedPeers<Set<N>>,
    },
    ResetPeerSets {
        owner: N,
    },
    PeerSet {
        owner: Option<N>,
        id: u64,
        response: oneshot::Sender<Option<TrackedPeers<Set<N>>>>,
    },
    Subscribe {
        owner: Option<N>,
        response: oneshot::Sender<PeerSetSubscription<N>>,
    },
    SubscribePeers {
        exclude: N,
        sender: ring::Sender<Vec<N>>,
    },
    LimitBandwidth {
        name: N,
        egress_cap: Option<usize>,
        ingress_cap: Option<usize>,
        result: oneshot::Sender<()>,
    },
    AddLink {
        sender: N,
        receiver: N,
        sampler: Normal<f64>,
        success_rate: Probability,
        result: oneshot::Sender<Result<(), Error>>,
    },
    RemoveLink {
        sender: N,
        receiver: N,
        result: oneshot::Sender<Result<(), Error>>,
    },
    Block {
        /// The name of the peer sending the block request.
        from: N,
        /// The name of the peer to block.
        to: N,
    },
    Unblock {
        /// The name of the peer lifting the block.
        from: N,
        /// The name of the peer to unblock.
        to: N,
        /// One-shot channel to confirm the block was lifted.
        result: oneshot::Sender<Result<(), Error>>,
    },
    Blocked {
        result: oneshot::Sender<Result<Vec<(N, N)>, Error>>,
    },
    SubscribeBlocked {
        /// The name of the peer whose blocked set is subscribed to.
        from: N,
        sender: ring::Sender<Set<N>>,
    },
}

impl<N: Array, E: Clock> std::fmt::Debug for Message<N, E> {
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
            Self::AddLink { .. } => f.debug_struct("AddLink").finish_non_exhaustive(),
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

fn enqueue<N: Array, E: Clock>(
    sender: &mpsc::UnboundedSender<Message<N, E>>,
    message: Message<N, E>,
) -> Feedback {
    if sender.send_lossy(message) {
        Feedback::Ok
    } else {
        Feedback::Closed
    }
}

async fn request<N, E, R, F>(
    sender: &mpsc::UnboundedSender<Message<N, E>>,
    make_msg: F,
) -> Option<R>
where
    N: Array,
    E: Clock,
    R: Send,
    F: FnOnce(oneshot::Sender<R>) -> Message<N, E> + Send,
{
    sender.request(make_msg).await
}

/// Describes a connection between two peers.
///
/// Links are unidirectional (and must be set up in both directions
/// for a bidirectional connection).
#[derive(Clone)]
pub struct Link {
    /// Mean latency for the delivery of a message.
    pub latency: Duration,

    /// Standard deviation of the latency for the delivery of a message.
    pub jitter: Duration,

    /// Probability of a message being delivered successfully.
    pub success_rate: Probability,
}

/// Interface for modifying the simulated network.
///
/// At any point, peers can be added/removed and links
/// between said peers can be modified.
#[derive(Debug)]
pub struct Oracle<N: Array, E: Clock> {
    sender: mpsc::UnboundedSender<Message<N, E>>,
}

impl<N: Array, E: Clock> Clone for Oracle<N, E> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
        }
    }
}

impl<N: Array, E: Clock> Oracle<N, E> {
    /// Create a new instance of the oracle.
    pub(crate) const fn new(sender: mpsc::UnboundedSender<Message<N, E>>) -> Self {
        Self { sender }
    }

    /// Create a new [Control] interface for some peer.
    pub fn control(&self, me: N) -> Control<N, E> {
        Control {
            me,
            sender: self.sender.clone(),
        }
    }

    /// Create a new [Manager] for the network-wide peer sets.
    ///
    /// Useful for mocking [crate::authenticated::discovery].
    pub fn manager(&self) -> Manager<N, E> {
        Manager {
            oracle: self.clone(),
            owner: None,
        }
    }

    /// Create a new [SocketManager] for the network-wide peer sets.
    ///
    /// Useful for mocking [crate::authenticated::lookup].
    pub fn socket_manager(&self) -> SocketManager<N, E> {
        SocketManager {
            oracle: self.clone(),
            owner: None,
        }
    }

    /// Return a list of all blocked peers.
    pub async fn blocked(&self) -> Result<Vec<(N, N)>, Error> {
        request(&self.sender, |result| Message::Blocked { result })
            .await
            .ok_or(Error::NetworkClosed)?
    }

    /// Lift a block that `from` placed on `to`.
    pub async fn unblock(&self, from: N, to: N) -> Result<(), Error> {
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
        name: N,
        egress_cap: Option<usize>,
        ingress_cap: Option<usize>,
    ) -> Result<(), Error> {
        request(&self.sender, move |result| Message::LimitBandwidth {
            name,
            egress_cap,
            ingress_cap,
            result,
        })
        .await
        .ok_or(Error::NetworkClosed)
    }

    /// Create a unidirectional link between two peers.
    ///
    /// Link can be called multiple times for the same sender/receiver. The latest
    /// setting will be used.
    ///
    /// Link can be called before a peer is registered or bandwidth is specified.
    pub async fn add_link(&self, sender: N, receiver: N, config: Link) -> Result<(), Error> {
        // Sanity checks
        if sender == receiver {
            return Err(Error::LinkingSelf);
        }

        // Convert Duration to milliseconds as f64 for the Normal distribution
        let latency_ms = config.latency.as_secs_f64() * 1000.0;
        let jitter_ms = config.jitter.as_secs_f64() * 1000.0;

        // Create distribution
        let sampler = Normal::new(latency_ms, jitter_ms).unwrap();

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

    /// Remove a unidirectional link between two peers.
    ///
    /// If no link exists, this will return an error.
    pub async fn remove_link(&self, sender: N, receiver: N) -> Result<(), Error> {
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
    fn track(&self, owner: Option<N>, id: u64, peers: TrackedPeers<Set<N>>) -> Feedback {
        enqueue(&self.sender, Message::Track { owner, id, peers })
    }

    /// Get the primary and secondary peers for a given ID.
    async fn peer_set(&self, owner: Option<N>, id: u64) -> Option<TrackedPeers<Set<N>>> {
        request(&self.sender, move |response| Message::PeerSet {
            owner,
            id,
            response,
        })
        .await
        .flatten()
    }

    /// Subscribe to notifications when new peer sets are added.
    async fn subscribe(&self, owner: Option<N>) -> PeerSetSubscription<N> {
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
pub struct Manager<N: Array, E: Clock> {
    /// The oracle to send messages to.
    oracle: Oracle<N, E>,

    /// The peer whose own sets this manager tracks, or `None` for the network-wide sets.
    owner: Option<N>,
}

impl<N: Array, E: Clock> std::fmt::Debug for Manager<N, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Manager")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl<N: Array, E: Clock> Clone for Manager<N, E> {
    fn clone(&self) -> Self {
        Self {
            oracle: self.oracle.clone(),
            owner: self.owner.clone(),
        }
    }
}

impl<N: Array, E: Clock> crate::Provider for Manager<N, E> {
    type Name = N;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
        self.oracle.peer_set(self.owner.clone(), id).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::Name> {
        self.oracle.subscribe(self.owner.clone()).await
    }
}

impl<N: Array, E: Clock> crate::Manager for Manager<N, E> {
    type Suite = ();

    fn track<R>(&mut self, id: u64, peers: R) -> Feedback
    where
        R: Into<PeerSet<Self::Name, Self::Suite>> + Send,
    {
        let peers = peers.into().into_inner();
        self.oracle.track(
            self.owner.clone(),
            id,
            TrackedPeers::new(peers.primary.into_keys(), peers.secondary.into_keys()),
        )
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
pub struct SocketManager<N: Array, E: Clock> {
    /// The oracle to send messages to.
    oracle: Oracle<N, E>,

    /// The peer whose own sets this manager tracks, or `None` for the network-wide sets.
    owner: Option<N>,
}

impl<N: Array, E: Clock> std::fmt::Debug for SocketManager<N, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketManager")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl<N: Array, E: Clock> Clone for SocketManager<N, E> {
    fn clone(&self) -> Self {
        Self {
            oracle: self.oracle.clone(),
            owner: self.owner.clone(),
        }
    }
}

impl<N: Array, E: Clock> crate::Provider for SocketManager<N, E> {
    type Name = N;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
        self.oracle.peer_set(self.owner.clone(), id).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<N> {
        self.oracle.subscribe(self.owner.clone()).await
    }
}

impl<N: Array, E: Clock> crate::AddressableManager for SocketManager<N, E> {
    type Suite = ();

    fn track<R>(&mut self, id: u64, peers: R) -> Feedback
    where
        R: Into<AddressedPeerSet<Self::Name, Self::Suite>> + Send,
    {
        // Ignore all addresses (simulated network doesn't use them)
        let peers = peers.into().into_inner();
        self.oracle.track(
            self.owner.clone(),
            id,
            TrackedPeers::new(peers.primary.into_keys(), peers.secondary.into_keys()),
        )
    }

    fn overwrite(&mut self, _peers: Map<Self::Name, Address>) -> Feedback {
        // We consider all addresses to be valid, so this is a no-op
        Feedback::Ok
    }
}

/// Individual control interface for a peer in the simulated network.
#[derive(Debug)]
pub struct Control<N: Array, E: Clock> {
    /// The name of the peer this control interface is for.
    me: N,

    /// Sender for messages to the oracle.
    sender: mpsc::UnboundedSender<Message<N, E>>,
}

impl<N: Array, E: Clock> Clone for Control<N, E> {
    fn clone(&self) -> Self {
        Self {
            me: self.me.clone(),
            sender: self.sender.clone(),
        }
    }
}

impl<N: Array, E: Clock> Control<N, E> {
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
    ) -> Result<(Sender<N, E>, Receiver<N>), Error> {
        let name = self.me.clone();
        request(&self.sender, move |result| Message::Register {
            channel,
            name,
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
    pub fn manager(&self) -> Manager<N, E> {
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
    pub fn socket_manager(&self) -> SocketManager<N, E> {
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

impl<N: Array, E: Clock> crate::Blocker for Control<N, E> {
    type Name = N;

    fn block(&mut self, peer: N) -> Feedback {
        enqueue(
            &self.sender,
            Message::Block {
                from: self.me.clone(),
                to: peer,
            },
        )
    }

    fn blocked(&mut self) -> BlockedSubscription<N> {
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
