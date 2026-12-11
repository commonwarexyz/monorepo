use super::Reservation;
use crate::{
    AddressedPeerSet, BlockedSubscription, Ingress, PeerSetSubscription, TrackedPeers,
    authenticated::{
        Suite,
        dialing::{Decision, Dialable, Pair},
        lookup::actors::{peer, tracker::Metadata},
    },
    sizing::peer_set_size,
    types::Address,
};
use commonware_actor::{
    Feedback,
    mailbox::{self, Policy},
};
use commonware_utils::{
    Array, NZUsize,
    channel::{mpsc, oneshot, ring},
    ordered::{Map, Set},
};
use std::{collections::VecDeque, net::IpAddr};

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
    Block { name: N },
    /// Subscribe to the set of peers this node currently blocks.
    SubscribeBlocked { sender: ring::Sender<Set<N>> },

    /// Notify the tracker that a peer has been successfully connected.
    ///
    /// The tracker answers once it admits the connection. If it refuses the connection, the
    /// channel is dropped.
    Connect {
        /// The name of the peer.
        name: N,

        /// The own suite the handshake of the connection used.
        own: S,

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
        /// The name of the peer.
        name: N,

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
    /// The tracker responds with the reservation, the address to dial and the [Pair] to dial
    /// under. It responds with `None` if the reservation cannot be granted (e.g., if no pair
    /// ranks ahead of the one the peer is connected under, or the peer is blocked or already has
    /// an active reservation).
    Dial {
        /// The name of the peer to reserve.
        name: N,

        /// Sender to respond with the reservation, ingress address, and the pair to dial under.
        #[allow(clippy::type_complexity)]
        reservation: oneshot::Sender<Option<(Reservation<N, S>, Ingress, Pair<S>)>>,
    },

    /// Check if a peer is acceptable (can accept an incoming connection from them).
    Acceptable {
        /// The name of the peer to check.
        name: N,

        /// The IP address the peer connected from.
        source_ip: IpAddr,

        /// The sender to respond with the decision for the claim: the pairs to accept a
        /// connection from the peer under, or none if it is not acceptable.
        responder: oneshot::Sender<Decision<S>>,
    },

    /// Request a reservation for a particular peer.
    ///
    /// The tracker reserves the connection under the decision the listener took for the claim
    /// before the handshake ([Message::Acceptable]). It does not rank the pair again. The
    /// connection becomes the peer's connection if the peer has none and none reserved, and a
    /// replacement if the peer still has the connection the decision was taken against and no
    /// replacement reserved.
    ///
    /// The tracker responds with `None` if the reservation cannot be granted: the decision does
    /// not admit the pair, the peer is no longer eligible (e.g., blocked), its suite is no
    /// longer accepted, its connections changed since the decision, or its cooldown runs.
    Listen {
        /// The name of the peer to reserve.
        name: N,

        /// The IP address the peer connected from.
        source_ip: IpAddr,

        /// The suite the peer was authenticated under.
        suite: S,

        /// The own suite the local node answered under.
        own: S,

        /// What the tracker answered for the claim of this handshake.
        decision: Decision<S>,

        /// The sender to respond with the reservation.
        reservation: oneshot::Sender<Option<Reservation<N, S>>>,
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

    /// Send a `Connect` message to the tracker for a connection whose handshake used the own
    /// suite `own`.
    ///
    /// Returns `true` once the tracker admits the connection, and `false` if it refuses the
    /// connection or is shut down.
    pub(crate) async fn connect(&self, name: N, own: S, peer: peer::Mailbox) -> bool {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Connect {
            name,
            own,
            peer,
            responder,
        });
        receiver.await.is_ok()
    }

    /// Send a `Routed` message to the tracker.
    pub(crate) fn routed(&self, name: N, id: u64) -> Feedback {
        self.0.enqueue(Message::Routed { name, id })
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
    pub(crate) async fn dial(&self, name: N) -> Option<(Reservation<N, S>, Ingress, Pair<S>)> {
        let (reservation, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Dial { name, reservation });
        receiver.await.ok().flatten()
    }

    /// Send an `Acceptable` message to the tracker.
    ///
    /// Returns the decision for the claim: the pairs to accept a connection from the peer under,
    /// most preferred first, or none if the peer is not acceptable or the tracker is shut down.
    /// The tracker keeps nothing for a claim. Hand the decision back to [Self::listen].
    pub(crate) async fn acceptable(&self, name: N, source_ip: IpAddr) -> Decision<S> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Acceptable {
            name,
            source_ip,
            responder,
        });
        receiver.await.unwrap_or(Decision {
            live: None,
            pairs: Vec::new(),
        })
    }

    /// Send a `Listen` message to the tracker for a peer authenticated under `suite` by a
    /// handshake the local node answered under `own`, with the `decision` the tracker gave for
    /// the claim of that handshake ([Self::acceptable]).
    ///
    /// Returns `None` if the tracker is shut down.
    pub(crate) async fn listen(
        &self,
        name: N,
        source_ip: IpAddr,
        suite: S,
        own: S,
        decision: Decision<S>,
    ) -> Option<Reservation<N, S>> {
        let (reservation, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Listen {
            name,
            source_ip,
            suite,
            own,
            decision,
            reservation,
        });
        receiver.await.ok().flatten()
    }
}

#[cfg(test)]
impl<N: Array, S: Suite> Mailbox<N, S> {
    /// Asks the tracker for its decision and reserves a handshake under it, as a listener does
    /// when no time passes between the two.
    pub(crate) async fn accept(
        &self,
        name: N,
        source_ip: IpAddr,
        suite: S,
        own: S,
    ) -> Option<Reservation<N, S>> {
        let decision = self.acceptable(name.clone(), source_ip).await;
        self.listen(name, source_ip, suite, own, decision).await
    }
}

/// Allows releasing reservations
#[derive(Clone, Debug)]
pub struct Releaser<N: Array, S> {
    sender: mailbox::Sender<Message<N, S>>,
}

impl<N: Array, S> Releaser<N, S> {
    /// Create a new releaser.
    pub(crate) const fn new(sender: mailbox::Sender<Message<N, S>>) -> Self {
        Self { sender }
    }

    /// Release a reservation.
    pub fn release(&mut self, metadata: Metadata<N>, id: u64) -> Feedback {
        self.sender.enqueue(Message::Release { metadata, id })
    }
}

/// Mechanism to register authorized peers.
///
/// Peers that are not explicitly authorized
/// will be blocked by commonware-p2p.
///
/// `S` is the [Upgrader::Suite](commonware_stream::Upgrader::Suite) of the network's handshake,
/// registered per peer through [`AddressableManager::track`](crate::AddressableManager::track).
#[derive(Debug, Clone)]
pub struct Oracle<N: Array, S> {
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

impl<N: Array, S: Suite> crate::AddressableManager for Oracle<N, S> {
    type Suite = S;

    /// Tracks a primary peer set and secondary peers with the address and suite of each peer.
    ///
    /// Each tracked peer set keeps the suite it registers for a peer until the set is evicted:
    ///
    /// ```text
    ///   tracked sets       set 5: P -> A      set 6: P -> B
    ///   dial P             under B, the suite of the latest set that names P, then under A
    ///                      if a dial fails and set 5 names both
    ///   P dials            accepted under B or A
    ///   set 5 evicted      a connection made under A is closed
    /// ```
    ///
    /// The [module documentation](crate::authenticated::lookup) describes the order of the pairs
    /// a peer is dialed under, how long a suite stays accepted, and how to change keys.
    ///
    /// A tracker compares suite values, so register a peer whose suite does not change with the
    /// same value as before. A newer set may give a peer a new key under the SAKE V2 scheme byte
    /// of an older suite. The peer is then accepted under either key while a tracked set
    /// registers it, and a connection under the older key moves to the newer one. Register each
    /// set through one registry entry created from the node's handshake, as in
    /// `oracle.track(index, entry.peers(peers))`.
    ///
    /// Peer sets may map several names to one key, and p2p does not check this. An application
    /// that needs one name per key, or that takes keys from parties it does not trust, must check
    /// that keys are unique and verify a proof of possession for each before it calls `track`.
    ///
    /// # Panics
    ///
    /// Panics if the peer set exceeds the configured maximum number of peers per set.
    fn track<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<AddressedPeerSet<Self::Name, Self::Suite>> + Send,
    {
        let peers = peers.into().into_inner();
        self.assert_peer_set_size(&peers);
        self.sender.enqueue(Message::Register { index, peers })
    }

    fn overwrite(&mut self, peers: Map<Self::Name, Address>) -> Feedback {
        self.sender.enqueue(Message::Overwrite { peers })
    }
}

impl<N: Array, S: Suite> crate::Blocker for Oracle<N, S> {
    type Name = N;

    fn block(&mut self, peer: Self::Name) -> Feedback {
        self.sender.enqueue(Message::Block { name: peer })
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
            Map::try_from([(peer_1, Address::from(addr_1))]).unwrap(),
            Map::try_from([(peer_2, Address::from(addr_2))]).unwrap(),
        );

        oracle.track(0, peers);
    }
}
