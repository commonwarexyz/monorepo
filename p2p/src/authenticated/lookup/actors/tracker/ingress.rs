use super::Reservation;
use crate::{
    BlockedSubscription, Ingress, PeerSetSubscription, TrackedPeers,
    authenticated::{
        Suite,
        dialing::Dialable,
        lookup::actors::{peer, tracker::Metadata},
    },
    sizing::peer_set_size,
    types::Address,
};
use commonware_actor::{
    Feedback,
    mailbox::{self, Policy},
};
use commonware_stream::SakeCupsSuite;
use commonware_utils::{
    Array, NZUsize,
    channel::{mpsc, oneshot, ring},
    ordered::{Map, Set},
};
use std::{collections::VecDeque, fmt, net::IpAddr, sync::Arc};

/// Messages that can be sent to the tracker actor.
#[derive(Debug)]
pub enum Message<N: Array, S> {
    /// Register a peer set at a given index.
    Register {
        index: u64,
        peers: TrackedPeers<Map<N, (Address, S)>>,
    },

    /// Update addresses for multiple peers without creating a new peer set.
    Overwrite { peers: Map<N, Address> },

    /// Fetch primary and secondary peers for a given ID.
    PeerSet {
        /// The index of the peer set to fetch.
        index: u64,
        /// One-shot channel to send the tracked peers.
        responder: oneshot::Sender<Option<TrackedPeers<Set<N>>>>,
    },
    /// Subscribe to notifications when new peer sets are added.
    Subscribe {
        /// One-shot channel to send the subscription receiver.
        responder: oneshot::Sender<PeerSetSubscription<N>>,
    },

    /// Block a peer, disconnecting them if currently connected and preventing future connections
    /// for as long as the peer remains in at least one active peer set.
    Block { public_key: N },
    /// Subscribe to the set of peers this node currently blocks.
    SubscribeBlocked { sender: ring::Sender<Set<N>> },

    /// Notify the tracker that a peer has been successfully connected.
    ///
    /// The tracker answers once it admits the connection. If it refuses the connection, the
    /// channel is dropped.
    Connect {
        /// The public key of the peer.
        public_key: N,

        /// The mailbox of the peer actor.
        peer: peer::Mailbox,

        /// One-shot channel answered on admission. Dropped if the connection is refused.
        responder: oneshot::Sender<()>,
    },

    /// Notify the tracker that this end's router has installed connection `id` with a peer.
    ///
    /// If reservation `id` holds the peer's replacement and the tracker still holds that
    /// replacement, the tracker closes the connection it replaces.
    Routed {
        /// The public key of the peer.
        public_key: N,

        /// The reservation of the connection.
        id: u64,
    },

    /// Request a list of dialable peers.
    Dialable {
        /// One-shot channel to send the dialable peers and next query deadline.
        responder: oneshot::Sender<Dialable<N>>,
    },

    /// Request a reservation for a particular peer to dial.
    ///
    /// The tracker will respond with an [`Option<(Reservation<N>, Ingress, S)>`], which will be
    /// `None` if the reservation cannot be granted (e.g., if the peer is already connected under
    /// its latest suite, blocked or already has an active reservation).
    Dial {
        /// The public key of the peer to reserve.
        public_key: N,

        /// Sender to respond with the reservation, ingress address, and suite.
        reservation: oneshot::Sender<Option<(Reservation<N>, Ingress, S)>>,
    },

    /// Check if a peer is acceptable (can accept an incoming connection from them).
    Acceptable {
        /// The public key of the peer to check.
        public_key: N,

        /// The IP address the peer connected from.
        source_ip: IpAddr,

        /// The sender to respond with the suites to accept the peer under, or none if it is not
        /// acceptable.
        responder: oneshot::Sender<Vec<S>>,
    },

    /// Request a reservation for a particular peer.
    ///
    /// The tracker will respond with an [`Option<Reservation<N>>`], which will be `None` if  the
    /// reservation cannot be granted (e.g., if the peer is already connected and the suite is not
    /// preferred over the one it is connected under, blocked or already has an active
    /// reservation).
    Listen {
        /// The public key of the peer to reserve.
        public_key: N,

        /// The IP address the peer connected from.
        source_ip: IpAddr,

        /// The suite the peer was authenticated under.
        suite: S,

        /// The sender to respond with the reservation.
        reservation: oneshot::Sender<Option<Reservation<N>>>,
    },

    /// Release a reservation.
    Release {
        /// The metadata of the reservation to release.
        metadata: Metadata<N>,

        /// The identifier of the reservation to release.
        id: u64,
    },
}

impl<N: Array, S> Policy for Message<N, S> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        overflow.push_back(message);
    }
}

/// Mailbox for sending messages to the tracker actor.
#[derive(Clone, Debug)]
pub struct Mailbox<N: Array, S>(mailbox::Sender<Message<N, S>>);

impl<N: Array, S: Suite> Mailbox<N, S> {
    pub(crate) const fn new(sender: mailbox::Sender<Message<N, S>>) -> Self {
        Self(sender)
    }

    /// Send a `Connect` message to the tracker.
    ///
    /// Returns `true` once the tracker admits the connection, and `false` if it refuses the
    /// connection or is shut down.
    pub(crate) async fn connect(&self, public_key: N, peer: peer::Mailbox) -> bool {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Connect {
            public_key,
            peer,
            responder,
        });
        receiver.await.is_ok()
    }

    /// Send a `Routed` message to the tracker.
    pub(crate) fn routed(&self, public_key: N, id: u64) -> Feedback {
        self.0.enqueue(Message::Routed { public_key, id })
    }

    /// Request dialable peers from the tracker.
    ///
    /// Returns an empty response if the tracker is shut down.
    pub(crate) async fn dialable(&self) -> Dialable<N> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Dialable { responder });
        receiver.await.unwrap_or_default()
    }

    /// Send a `Dial` message to the tracker.
    ///
    /// Returns `None` if the tracker is shut down.
    pub(crate) async fn dial(&self, public_key: N) -> Option<(Reservation<N>, Ingress, S)> {
        let (reservation, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Dial {
            public_key,
            reservation,
        });
        receiver.await.ok().flatten()
    }

    /// Send an `Acceptable` message to the tracker.
    ///
    /// Returns the suites to accept the peer under, from its latest peer set to its oldest, or
    /// none if the peer is not acceptable or the tracker is shut down.
    pub(crate) async fn acceptable(&self, public_key: N, source_ip: IpAddr) -> Vec<S> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Acceptable {
            public_key,
            source_ip,
            responder,
        });
        receiver.await.unwrap_or_default()
    }

    /// Send a `Listen` message to the tracker for a peer authenticated under `suite`.
    ///
    /// Returns `None` if the tracker is shut down.
    pub(crate) async fn listen(
        &self,
        public_key: N,
        source_ip: IpAddr,
        suite: S,
    ) -> Option<Reservation<N>> {
        let (reservation, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Listen {
            public_key,
            source_ip,
            suite,
            reservation,
        });
        receiver.await.ok().flatten()
    }
}

/// Allows releasing reservations
///
/// The tracker's suite type is erased so a reservation names only its peer.
#[derive(Clone)]
pub struct Releaser<N: Array> {
    release: Arc<dyn Fn(Metadata<N>, u64) -> Feedback + Send + Sync>,
}

impl<N: Array> fmt::Debug for Releaser<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Releaser").finish_non_exhaustive()
    }
}

impl<N: Array> Releaser<N> {
    /// Create a new releaser.
    pub(crate) fn new<S: Suite>(sender: mailbox::Sender<Message<N, S>>) -> Self {
        Self {
            release: Arc::new(move |metadata, id| {
                sender.enqueue(Message::Release { metadata, id })
            }),
        }
    }

    /// Release a reservation.
    pub fn release(&mut self, metadata: Metadata<N>, id: u64) -> Feedback {
        (self.release)(metadata, id)
    }
}

/// Mechanism to register authorized peers.
///
/// Peers that are not explicitly authorized
/// will be blocked by commonware-p2p.
///
/// `S` is the [Upgrader::Suite](commonware_stream::Upgrader::Suite) of the network's handshake.
/// [`Self::track_suites`] names the suite of each peer, and [`Self::with_suite`] binds one
/// explicit suite for callers that use [`AddressableManager`](crate::AddressableManager).
#[derive(Debug, Clone)]
pub struct Oracle<N: Array, S = SakeCupsSuite> {
    sender: mailbox::Sender<Message<N, S>>,
    local: N,
    max_peers_per_set: usize,
}

impl<N: Array, S: Suite> Oracle<N, S> {
    pub(super) const fn new(
        sender: mailbox::Sender<Message<N, S>>,
        local: N,
        max_peers_per_set: usize,
    ) -> Self {
        Self {
            sender,
            local,
            max_peers_per_set,
        }
    }

    /// The bounded channel capacities are derived from `max_peers_per_set`, so enforce the bound
    /// before enqueueing an update that would violate that sizing invariant.
    fn assert_peer_set_size(&self, peers: &TrackedPeers<Map<N, (Address, S)>>) {
        let peer_count = peer_set_size(
            peers.primary.keys().iter(),
            peers.secondary.keys().iter(),
            Some(&self.local),
        );
        assert!(
            peer_count <= self.max_peers_per_set,
            "peer set too large: {peer_count} > {}",
            self.max_peers_per_set
        );
    }

    /// Tracks a primary peer set and secondary peers like
    /// [`AddressableManager::track`](crate::AddressableManager::track), with the address of each
    /// peer and the suite to connect to it under.
    ///
    /// Each tracked peer set keeps the suite it registers for a peer until the set is evicted:
    ///
    /// ```text
    ///   tracked sets       set 5: P -> A      set 6: P -> B
    ///   dial P             under B, the suite of the latest set that names P
    ///   P dials            accepted under B or A
    ///   set 5 evicted      a connection made under A is closed
    /// ```
    ///
    /// The [module documentation](crate::authenticated::lookup) describes how long a suite stays
    /// accepted and how to change suites.
    ///
    /// A tracker compares suite values, so register a peer whose suite does not change with the
    /// same value as before. Under SAKE V2, distinct active suites registered for one peer across
    /// overlapping tracked sets must carry distinct scheme bytes.
    ///
    /// # Panics
    ///
    /// Panics if the peer set exceeds the configured maximum number of peers per set.
    pub fn track_suites<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<Map<N, (Address, S)>>> + Send,
    {
        let peers = peers.into();
        self.assert_peer_set_size(&peers);
        self.sender.enqueue(Message::Register { index, peers })
    }

    /// Updates addresses like
    /// [`AddressableManager::overwrite`](crate::AddressableManager::overwrite). Each peer keeps
    /// its suites.
    pub fn overwrite(&mut self, peers: Map<N, Address>) -> Feedback {
        self.sender.enqueue(Message::Overwrite { peers })
    }

    /// Returns a [`SuiteOracle`] that implements [`AddressableManager`](crate::AddressableManager)
    /// by registering every tracked peer under `suite`.
    pub fn with_suite(&self, suite: S) -> SuiteOracle<N, S> {
        SuiteOracle {
            oracle: self.clone(),
            suite,
        }
    }
}

impl<N: Array, S: Suite> crate::Provider for Oracle<N, S> {
    type Name = N;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::PeerSet {
            index: id,
            responder,
        });
        receiver.await.ok().flatten()
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::Name> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Subscribe { responder });
        receiver.await.unwrap_or_else(|_| {
            let (_, rx) = mpsc::unbounded_channel();
            rx
        })
    }
}

impl<N: Array> crate::AddressableManager for Oracle<N, ()> {
    fn track<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<Map<Self::Name, Address>>> + Send,
    {
        let peers = peers.into().map(|_, address| (address, ()));
        self.track_suites(index, peers)
    }

    fn overwrite(&mut self, peers: Map<Self::Name, Address>) -> Feedback {
        Self::overwrite(self, peers)
    }
}

/// Adapts an [`Oracle`] to [`AddressableManager`](crate::AddressableManager) by registering every
/// tracked peer under one caller-supplied suite.
#[derive(Debug, Clone)]
pub struct SuiteOracle<N: Array, S = SakeCupsSuite> {
    oracle: Oracle<N, S>,
    suite: S,
}

impl<N: Array, S: Suite> crate::Provider for SuiteOracle<N, S> {
    type Name = N;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
        self.oracle.peer_set(id).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::Name> {
        self.oracle.subscribe().await
    }
}

impl<N: Array, S: Suite> crate::AddressableManager for SuiteOracle<N, S> {
    fn track<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<Map<Self::Name, Address>>> + Send,
    {
        let peers = peers.into().map(|_, address| (address, self.suite.clone()));
        self.oracle.track_suites(index, peers)
    }

    fn overwrite(&mut self, peers: Map<Self::Name, Address>) -> Feedback {
        self.oracle.overwrite(peers)
    }
}

impl<N: Array, S: Suite> crate::Blocker for SuiteOracle<N, S> {
    type Name = N;

    fn block(&mut self, public_key: Self::Name) -> Feedback {
        self.oracle.sender.enqueue(Message::Block { public_key })
    }

    fn blocked(&mut self) -> BlockedSubscription<Self::Name> {
        self.oracle.blocked()
    }
}

impl<N: Array, S: Suite> crate::Blocker for Oracle<N, S> {
    type Name = N;

    fn block(&mut self, public_key: Self::Name) -> Feedback {
        self.sender.enqueue(Message::Block { public_key })
    }

    fn blocked(&mut self) -> BlockedSubscription<Self::Name> {
        let (sender, receiver) = ring::channel(NZUsize!(1));
        let _ = self.sender.enqueue(Message::SubscribeBlocked { sender });
        receiver
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AddressableManager as _;
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_utils::{NZUsize, ordered::Map};
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    #[should_panic(expected = "peer set too large: 3 > 2")]
    fn test_peer_set_limit_includes_local_identity() {
        let local = PrivateKey::from_seed(0).public_key();
        let (sender, _receiver) =
            mailbox::new::<Message<PublicKey, ()>>(crate::utils::mocks::Metrics, NZUsize!(1));
        let mut oracle = Oracle::new(sender, local, 2);
        let peer_1 = PrivateKey::from_seed(1).public_key();
        let peer_2 = PrivateKey::from_seed(2).public_key();
        let addr_1 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);
        let addr_2 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1002);
        let peers = TrackedPeers::new(
            Map::try_from([(peer_1, addr_1.into())]).unwrap(),
            Map::try_from([(peer_2, addr_2.into())]).unwrap(),
        );

        oracle.track(0, peers);
    }
}
