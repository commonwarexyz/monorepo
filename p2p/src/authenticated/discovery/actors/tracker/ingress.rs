use super::Reservation;
use crate::{
    BlockedSubscription, PeerSetSubscription, TrackedPeers,
    authenticated::{
        Suite,
        dialing::Dialable,
        discovery::{
            actors::{peer, tracker::Metadata},
            types,
        },
    },
    sizing::peer_set_size,
};
use commonware_actor::{
    Feedback,
    mailbox::{self, Policy},
};
use commonware_cryptography::PublicKey;
use commonware_utils::{
    NZUsize,
    channel::{mpsc, oneshot, ring},
    ordered::{Map, Set},
};
use std::{collections::VecDeque, fmt, sync::Arc};

/// Messages that can be sent to the tracker actor.
#[derive(Debug)]
pub enum Message<C: PublicKey, S> {
    /// Register a peer set at a given index.
    Register {
        index: u64,
        peers: TrackedPeers<Map<C, S>>,
    },

    /// Fetch primary and secondary peers for a given ID.
    PeerSet {
        /// The index of the peer set to fetch.
        index: u64,
        /// One-shot channel to send the tracked peers.
        responder: oneshot::Sender<Option<TrackedPeers<Set<C>>>>,
    },
    /// Subscribe to notifications when new peer sets are added.
    Subscribe {
        /// One-shot channel to send the subscription receiver.
        responder: oneshot::Sender<PeerSetSubscription<C>>,
    },

    /// Block a peer, disconnecting them if currently connected and preventing future connections
    /// for as long as the peer remains in at least one active peer set.
    Block { public_key: C },
    /// Subscribe to the set of peers this node currently blocks.
    SubscribeBlocked { sender: ring::Sender<Set<C>> },

    /// Notify the tracker that a peer has been successfully connected.
    ///
    /// If the tracker refuses the connection, the channel is dropped (signaling termination).
    /// Otherwise the tracker responds with the greeting info that must be sent to the peer before
    /// any other messages.
    Connect {
        /// The public key of the peer.
        public_key: C,

        /// The mailbox of the peer actor.
        peer: peer::Mailbox<C>,

        /// `true` if we are the dialer, `false` if we are the listener.
        dialer: bool,

        /// One-shot channel to return the greeting info. Dropped if the connection is refused.
        responder: oneshot::Sender<types::Info<C>>,
    },

    /// Notify the tracker that this end's router has installed connection `id` with a peer.
    ///
    /// If reservation `id` holds the peer's replacement and the tracker still holds that
    /// replacement, the tracker closes the connection it replaces.
    Routed {
        /// The public key of the peer.
        public_key: C,

        /// The reservation of the connection.
        id: u64,
    },

    /// Ready to send a [types::Payload::BitVec] message to a peer. This message doubles as a
    /// keep-alive signal to the peer.
    ///
    /// This request is formed on a recurring interval. The tracker sends any response to the
    /// mailbox of the connection that asks.
    Construct {
        /// The public key of the peer.
        public_key: C,

        /// The reservation of the connection that asks.
        id: u64,
    },

    /// Notify the tracker that a [types::Payload::BitVec] message has been received from a peer.
    ///
    /// The tracker will construct a [types::Payload::Peers] message in response and send it to the
    /// mailbox of the connection that received the bit vector.
    BitVec {
        /// The public key of the peer that sent the bit vector.
        public_key: C,

        /// The reservation of the connection that received the bit vector.
        id: u64,

        /// The bit vector received.
        bit_vec: types::BitVec,
    },

    /// Notify the tracker that a [types::Payload::Peers] message has been received from a peer.
    Peers {
        /// The list of peers received.
        peers: Vec<types::Info<C>>,
    },

    /// Request a list of dialable peers.
    Dialable {
        /// One-shot channel to send the dialable peers and next query deadline.
        responder: oneshot::Sender<Dialable<C>>,
    },

    /// Request a reservation for a particular peer to dial.
    ///
    /// The tracker will respond with an [`Option<(Reservation<C>, S)>`], which will be `None` if
    /// the reservation cannot be granted (e.g., if the peer is already connected under its latest
    /// suite, blocked or already has an active reservation).
    Dial {
        /// The public key of the peer to reserve.
        public_key: C,

        /// sender to respond with the reservation and the suite to dial under.
        reservation: oneshot::Sender<Option<(Reservation<C>, S)>>,
    },

    /// Check if a peer is acceptable (can accept an incoming connection from them).
    Acceptable {
        /// The public key of the peer to check.
        public_key: C,

        /// The sender to respond with the decision for the claim: the pairs to accept a
        /// connection from the peer under, or none if it is not acceptable.
        responder: oneshot::Sender<Decision<S>>,
    },

    /// Request a reservation for a particular peer.
    ///
    /// The tracker will respond with an [`Option<Reservation<C>>`], which will be `None` if  the
    /// reservation cannot be granted (e.g., if the peer is already connected and the pair is not
    /// preferred over the one it is connected under, blocked or already has an active
    /// reservation).
    Listen {
        /// The public key of the peer to reserve.
        public_key: C,

        /// The suite the peer was authenticated under.
        suite: S,

        /// The own suite the local node answered under.
        own: S,

        /// What the tracker answered for the claim of this handshake.
        decision: Decision<S>,

        /// The sender to respond with the reservation.
        reservation: oneshot::Sender<Option<Reservation<C>>>,
    },

    /// Release a reservation.
    Release {
        /// The metadata of the reservation to release.
        metadata: Metadata<C>,

        /// The identifier of the reservation to release.
        id: u64,
    },
}

impl<C: PublicKey, S> Policy for Message<C, S> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        overflow.push_back(message);
    }
}

/// Mailbox for sending messages to the tracker actor.
#[derive(Clone, Debug)]
pub struct Mailbox<C: PublicKey, S>(mailbox::Sender<Message<C, S>>);

impl<C: PublicKey, S: Suite> Mailbox<C, S> {
    pub(crate) const fn new(sender: mailbox::Sender<Message<C, S>>) -> Self {
        Self(sender)
    }

    /// Send a `Connect` message to the tracker and receive the greeting info.
    ///
    /// Returns the greeting info once the tracker admits the connection, and `None` if it
    /// refuses the connection or is shut down.
    pub(crate) async fn connect(
        &self,
        public_key: C,
        peer: peer::Mailbox<C>,
        dialer: bool,
    ) -> Option<types::Info<C>> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Connect {
            public_key,
            peer,
            dialer,
            responder,
        });
        receiver.await.ok()
    }

    /// Send a `Routed` message to the tracker.
    pub(crate) fn routed(&self, public_key: C, id: u64) -> Feedback {
        self.0.enqueue(Message::Routed { public_key, id })
    }

    /// Send a `Construct` message to the tracker.
    pub(crate) fn construct(&self, public_key: C, id: u64) -> Feedback {
        self.0.enqueue(Message::Construct { public_key, id })
    }

    /// Send a `BitVec` message to the tracker.
    pub(crate) fn bit_vec(&self, public_key: C, id: u64, bit_vec: types::BitVec) -> Feedback {
        self.0.enqueue(Message::BitVec {
            public_key,
            id,
            bit_vec,
        })
    }

    /// Send a `Peers` message to the tracker.
    pub(crate) fn peers(&self, peers: Vec<types::Info<C>>) -> Feedback {
        self.0.enqueue(Message::Peers { peers })
    }

    /// Request dialable peers from the tracker.
    ///
    /// Returns an empty response if the tracker is shut down.
    pub(crate) async fn dialable(&self) -> Dialable<C> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Dialable { responder });
        receiver.await.unwrap_or_default()
    }

    /// Send a `Dial` message to the tracker.
    ///
    /// Returns `None` if the tracker is shut down.
    pub(crate) async fn dial(&self, public_key: C) -> Option<(Reservation<C>, S)> {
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
    pub(crate) async fn acceptable(&self, public_key: C) -> Vec<S> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Acceptable {
            public_key,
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
    pub(crate) async fn listen(&self, public_key: C, suite: S) -> Option<Reservation<C>> {
        let (reservation, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Listen {
            public_key,
            suite,
            own,
            decision,
            reservation,
        });
        receiver.await.ok().flatten()
    }
}

/// Allows releasing reservations
///
/// The tracker's suite type is erased so a reservation names only its peer.
#[derive(Clone)]
pub struct Releaser<C: PublicKey> {
    release: Arc<dyn Fn(Metadata<C>, u64) -> Feedback + Send + Sync>,
}

impl<C: PublicKey> fmt::Debug for Releaser<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Releaser").finish_non_exhaustive()
    }
}

impl<C: PublicKey> Releaser<C> {
    /// Create a new releaser.
    pub(crate) fn new<S: Suite>(sender: mailbox::Sender<Message<C, S>>) -> Self {
        Self {
            release: Arc::new(move |metadata, id| {
                sender.enqueue(Message::Release { metadata, id })
            }),
        }
    }

    /// Release a reservation.
    pub fn release(&mut self, metadata: Metadata<N>, id: u64) -> Feedback {
        self.sender.enqueue(Message::Release { metadata, id })
    }
}

/// Mechanism to register authorized peers.
///
/// Peers that are not explicitly authorized will be blocked by commonware-p2p.
///
/// `S` is the [Upgrader::Suite](commonware_stream::Upgrader::Suite) of the network's handshake,
/// registered per peer through [`Manager::track`](crate::Manager::track).
#[derive(Debug, Clone)]
pub struct Oracle<C: PublicKey, S> {
    sender: mailbox::Sender<Message<C, S>>,
    local: C,
    max_peers_per_set: usize,
}

impl<C: PublicKey, S: Suite> Oracle<C, S> {
    pub(super) const fn new(
        sender: mailbox::Sender<Message<C, S>>,
        local: C,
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
    fn assert_peer_set_size(&self, peers: &TrackedPeers<Map<C, S>>) {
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

impl<C: PublicKey, S: Suite> crate::Provider for Oracle<C, S> {
    type Name = C;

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

impl<C: PublicKey, S: Suite> crate::Manager for Oracle<C, S> {
    type Suite = S;

    /// Tracks a primary peer set and secondary peers with the suite to connect to each peer under.
    ///
    /// Register a peer whose suite does not change with the same value as before, as
    /// [lookup](crate::authenticated::lookup) describes.
    ///
    /// Each tracked peer set keeps the suite it registers for a peer until the set is evicted:
    ///
    /// ```text
    ///   tracked sets       set 5: P -> A      set 6: P -> B
    ///   dial P             under B, the suite of the latest set that names P. If that dial
    ///                      fails, under A, when set 5 names the local node too
    ///   P dials            accepted under B or A
    ///   set 5 evicted      a connection under which P authenticated with A is closed
    /// ```
    ///
    /// P is accepted under B or A, also when they share a SAKE V2 scheme byte and differ in key,
    /// so P still on the key of A connects. The suite this set registers for the local node never
    /// closes a connection.
    ///
    /// A tracked peer set that names a bootstrapper replaces its suite. The bootstrapper keeps the
    /// suite of the latest set that named it after that set is evicted. Its configured suite
    /// applies until a set first names it.
    ///
    /// A peer's gossip is verified under its name. With [SakeCups](commonware_stream::SakeCups)
    /// the key a peer's suite gives it must therefore be its name, as a keyed suite ensures. A peer
    /// registered as a label for another key is not reliably dropped: its greeting record is not
    /// bound to the connection, so the holder of that key can present a record the name signed
    /// earlier.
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
        R: Into<PeerSet<Self::Name, Self::Suite>> + Send,
    {
        let peers = peers.into();
        self.assert_peer_set_size(&peers);
        self.sender.enqueue(Message::Register { index, peers })
    }
}

impl<C: PublicKey, S: Suite> crate::Blocker for Oracle<C, S> {
    type Name = C;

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
    use crate::Manager as _;
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_utils::{NZUsize, ordered::Set};

    fn oracle(
        local: PublicKey,
        max_peers_per_set: usize,
    ) -> (
        Oracle<PublicKey, ()>,
        mailbox::Receiver<Message<PublicKey, ()>>,
    ) {
        let (sender, receiver) =
            mailbox::new::<Message<PublicKey, ()>>(crate::utils::mocks::Metrics, NZUsize!(1));
        (Oracle::new(sender, local, max_peers_per_set), receiver)
    }

    #[test]
    #[should_panic(expected = "peer set too large: 3 > 2")]
    fn test_peer_set_limit_includes_local_identity() {
        let local = PrivateKey::from_seed(0).public_key();
        let (mut oracle, _receiver) = oracle(local, 2);
        let peer_1 = PrivateKey::from_seed(1).public_key();
        let peer_2 = PrivateKey::from_seed(2).public_key();

        oracle.track(0, Set::try_from([peer_1, peer_2]).unwrap());
    }

    #[test]
    #[should_panic(expected = "peer set too large: 3 > 2")]
    fn test_peer_set_limit_counts_secondary_peers() {
        let local = PrivateKey::from_seed(0).public_key();
        let (mut oracle, _receiver) = oracle(local.clone(), 2);
        let peer_1 = PrivateKey::from_seed(1).public_key();
        let peer_2 = PrivateKey::from_seed(2).public_key();
        let peers = TrackedPeers::new(
            Set::try_from([local]).unwrap(),
            Set::try_from([peer_1, peer_2]).unwrap(),
        );

        oracle.track(0, peers);
    }
}
