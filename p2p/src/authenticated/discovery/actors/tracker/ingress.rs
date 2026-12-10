use super::Reservation;
use crate::{
    BlockedSubscription, PeerSetSubscription, TrackedPeers,
    authenticated::{
        Keyed, Suite,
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
use commonware_stream::SakeCupsSuite;
use commonware_utils::{
    Array, NZUsize,
    channel::{mpsc, oneshot, ring},
    ordered::{Map, Set},
};
use std::{
    collections::VecDeque,
    fmt::{self, Debug},
    sync::Arc,
};

/// Messages that can be sent to the tracker actor.
///
/// `G` is the signature of an address record.
#[derive(Debug)]
pub enum Message<N: Array, S, G> {
    /// Register a peer set at a given index.
    Register {
        index: u64,
        peers: TrackedPeers<Map<N, S>>,
    },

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
    /// If the tracker refuses the connection, the channel is dropped (signaling termination).
    /// Otherwise the tracker responds with the greeting info that must be sent to the peer before
    /// any other messages.
    /// The greeting is signed for the suite of the connection.
    Connect {
        /// The public key of the peer.
        public_key: N,

        /// The suite the connection was authenticated under.
        suite: S,

        /// The mailbox of the peer actor.
        peer: peer::Mailbox<N, G>,

        /// `true` if we are the dialer, `false` if we are the listener.
        dialer: bool,

        /// One-shot channel to return the greeting info. Dropped if the connection is refused.
        responder: oneshot::Sender<types::Signed<N, G>>,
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

    /// Ready to send a [types::Payload::BitVec] message to a peer. This message doubles as a
    /// keep-alive signal to the peer.
    ///
    /// This request is formed on a recurring interval. The tracker sends any response to the
    /// mailbox of the connection that asks.
    Construct {
        /// The public key of the peer.
        public_key: N,

        /// The reservation of the connection that asks.
        id: u64,
    },

    /// Notify the tracker that a [types::Payload::BitVec] message has been received from a peer.
    ///
    /// The tracker may answer with a [types::Payload::Peers] or [types::Payload::NamedPeers]
    /// message, sent to the mailbox of the connection that received the bit vector.
    BitVec {
        /// The public key of the peer that sent the bit vector.
        public_key: N,

        /// The reservation of the connection that received the bit vector.
        id: u64,

        /// The bit vector received.
        bit_vec: types::BitVec,
    },

    /// Notify the tracker that legacy keyed peer records have been received from a peer.
    Keyed {
        /// The list of peers received, each verified under the key its name is.
        peers: Vec<types::Info<N, G>>,
    },

    /// Notify the tracker that verified peer records or a greeting have been received from a peer.
    Peers {
        /// The list of peers received, each with the suite it was verified under.
        peers: Vec<(types::Signed<N, G>, S)>,
    },

    /// Request a list of dialable peers.
    Dialable {
        /// One-shot channel to send the dialable peers and next query deadline.
        responder: oneshot::Sender<Dialable<N>>,
    },

    /// Request a reservation for a particular peer to dial.
    ///
    /// The tracker will respond with an [`Option<(Reservation<C>, S)>`], which will be `None` if
    /// the reservation cannot be granted (e.g., if the peer is already connected under its latest
    /// suite, blocked or already has an active reservation).
    Dial {
        /// The public key of the peer to reserve.
        public_key: N,

        /// sender to respond with the reservation and the suite to dial under.
        reservation: oneshot::Sender<Option<(Reservation<N>, S)>>,
    },

    /// Check if a peer is acceptable (can accept an incoming connection from them).
    Acceptable {
        /// The public key of the peer to check.
        public_key: N,

        /// The sender to respond with the suites to accept the peer under, or none if it is not
        /// acceptable.
        responder: oneshot::Sender<Vec<S>>,
    },

    /// Request a reservation for a particular peer.
    ///
    /// The tracker will respond with an [`Option<Reservation<C>>`], which will be `None` if  the
    /// reservation cannot be granted (e.g., if the peer is already connected and the suite is not
    /// preferred over the one it is connected under, blocked or already has an active
    /// reservation).
    Listen {
        /// The public key of the peer to reserve.
        public_key: N,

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

impl<N: Array, S, G> Policy for Message<N, S, G> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        overflow.push_back(message);
    }
}

/// Mailbox for sending messages to the tracker actor.
#[derive(Debug)]
pub struct Mailbox<N: Array, S, G>(mailbox::Sender<Message<N, S, G>>);

impl<N: Array, S, G> Clone for Mailbox<N, S, G> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<N: Array, S: Suite, G> Mailbox<N, S, G> {
    pub(crate) const fn new(sender: mailbox::Sender<Message<N, S, G>>) -> Self {
        Self(sender)
    }

    /// Send a `Connect` message to the tracker for a connection authenticated under `suite`
    /// and receive the greeting info.
    ///
    /// Returns the greeting info once the tracker admits the connection, and `None` if it
    /// refuses the connection or is shut down.
    pub(crate) async fn connect(
        &self,
        public_key: N,
        suite: S,
        peer: peer::Mailbox<N, G>,
        dialer: bool,
    ) -> Option<types::Signed<N, G>> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Connect {
            public_key,
            suite,
            peer,
            dialer,
            responder,
        });
        receiver.await.ok()
    }

    /// Send a `Routed` message to the tracker.
    pub(crate) fn routed(&self, public_key: N, id: u64) -> Feedback {
        self.0.enqueue(Message::Routed { public_key, id })
    }

    /// Send a `Construct` message to the tracker.
    pub(crate) fn construct(&self, public_key: N, id: u64) -> Feedback {
        self.0.enqueue(Message::Construct { public_key, id })
    }

    /// Send a `BitVec` message to the tracker.
    pub(crate) fn bit_vec(&self, public_key: N, id: u64, bit_vec: types::BitVec) -> Feedback {
        self.0.enqueue(Message::BitVec {
            public_key,
            id,
            bit_vec,
        })
    }

    /// Send a `Keyed` message to the tracker, with entries verified under the keys that identify them.
    ///
    pub(crate) fn keyed(&self, peers: Vec<types::Info<N, G>>) -> Feedback {
        self.0.enqueue(Message::Keyed { peers })
    }

    /// Send a `Peers` message to the tracker, with the suite each entry was verified under.
    pub(crate) fn peers(&self, peers: Vec<(types::Signed<N, G>, S)>) -> Feedback {
        self.0.enqueue(Message::Peers { peers })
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
    pub(crate) async fn dial(&self, public_key: N) -> Option<(Reservation<N>, S)> {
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
    pub(crate) async fn acceptable(&self, public_key: N) -> Vec<S> {
        let (responder, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Acceptable {
            public_key,
            responder,
        });
        receiver.await.unwrap_or_default()
    }

    /// Send a `Listen` message to the tracker for a peer authenticated under `suite`.
    ///
    /// Returns `None` if the tracker is shut down.
    pub(crate) async fn listen(&self, public_key: N, suite: S) -> Option<Reservation<N>> {
        let (reservation, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Listen {
            public_key,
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
    pub(crate) fn new<S: Suite, G: Send + 'static>(
        sender: mailbox::Sender<Message<N, S, G>>,
    ) -> Self {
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

/// Control messages sent by an [`Oracle`] to the tracker actor with the gossip signature type
/// erased.
enum OracleMessage<N: Array, S> {
    Register {
        index: u64,
        peers: TrackedPeers<Map<N, S>>,
    },
    PeerSet {
        index: u64,
        responder: oneshot::Sender<Option<TrackedPeers<Set<N>>>>,
    },
    Subscribe {
        responder: oneshot::Sender<PeerSetSubscription<N>>,
    },
    Block {
        public_key: N,
    },
    SubscribeBlocked {
        sender: ring::Sender<Set<N>>,
    },
}

/// Mechanism to register authorized peers.
///
/// Peers that are not explicitly authorized
/// will be blocked by commonware-p2p.
///
/// `S` is the [Upgrader::Suite](commonware_stream::Upgrader::Suite) of the network's handshake.
/// [`Manager::track`](crate::Manager::track) registers every peer under the suite that follows
/// from its name ([`Keyed`]), and [`Self::track_suites`] names the suite of each peer.
///
/// `S` defaults to the suite of a [SakeCups](commonware_stream::SakeCups) network whose peers are
/// named by their keys.
pub struct Oracle<N: Array, S = SakeCupsSuite> {
    send: Arc<dyn Fn(OracleMessage<N, S>) -> Feedback + Send + Sync>,
    local: N,
    max_peers_per_set: usize,
}

impl<N: Array, S> Clone for Oracle<N, S> {
    fn clone(&self) -> Self {
        Self {
            send: self.send.clone(),
            local: self.local.clone(),
            max_peers_per_set: self.max_peers_per_set,
        }
    }
}

impl<N: Array, S> fmt::Debug for Oracle<N, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Oracle")
            .field("local", &self.local)
            .field("max_peers_per_set", &self.max_peers_per_set)
            .finish_non_exhaustive()
    }
}

impl<N: Array, S: Suite> Oracle<N, S> {
    pub(super) fn new<G: Send + 'static>(
        sender: mailbox::Sender<Message<N, S, G>>,
        local: N,
        max_peers_per_set: usize,
    ) -> Self {
        Self {
            send: Arc::new(move |msg| {
                let message = match msg {
                    OracleMessage::Register { index, peers } => Message::Register { index, peers },
                    OracleMessage::PeerSet { index, responder } => {
                        Message::PeerSet { index, responder }
                    }
                    OracleMessage::Subscribe { responder } => Message::Subscribe { responder },
                    OracleMessage::Block { public_key } => Message::Block { public_key },
                    OracleMessage::SubscribeBlocked { sender } => {
                        Message::SubscribeBlocked { sender }
                    }
                };
                sender.enqueue(message)
            }),
            local,
            max_peers_per_set,
        }
    }

    /// The bounded channel capacities are derived from `max_peers_per_set`, so enforce the bound
    /// before enqueueing an update that would violate that sizing invariant.
    fn assert_peer_set_size(&self, peers: &TrackedPeers<Map<N, S>>) {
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
    /// [`Manager::track`](crate::Manager::track), with the suite to connect to each peer under.
    ///
    /// Register a peer whose suite does not change with the same value as before, as
    /// [lookup](crate::authenticated::lookup::Oracle::track_suites) describes.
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
    /// A bootstrapper that no tracked peer set names is reached under the suite the handshake gives
    /// its name ([Records::default_suite](crate::authenticated::discovery::Records::default_suite)), and not at
    /// all if it gives none. A peer set that registers another suite for a bootstrapper ends that
    /// for good, unless both suites give the bootstrapper the key its name is.
    ///
    /// A peer's address records are verified under the key its suite gives it, as its
    /// connections are. A record learned for a peer is kept while a tracked set registers the
    /// suite it was verified under, and is shared only for a set that registers that suite. Named
    /// records bind the peer name, address, timestamp, and scheme byte in their signature.
    ///
    /// # Panics
    ///
    /// Panics if the peer set exceeds the configured maximum number of peers per set.
    pub fn track_suites<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<Map<N, S>>> + Send,
    {
        let peers = peers.into();
        self.assert_peer_set_size(&peers);
        (self.send)(OracleMessage::Register { index, peers })
    }
}

impl<N: Array, S: Suite> crate::Provider for Oracle<N, S> {
    type Name = N;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
        let (responder, receiver) = oneshot::channel();
        let _ = (self.send)(OracleMessage::PeerSet {
            index: id,
            responder,
        });
        receiver.await.ok().flatten()
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::Name> {
        let (responder, receiver) = oneshot::channel();
        let _ = (self.send)(OracleMessage::Subscribe { responder });
        receiver.await.unwrap_or_else(|_| {
            let (_, rx) = mpsc::unbounded_channel();
            rx
        })
    }
}

impl<N: Array, S: Keyed<N>> crate::Manager for Oracle<N, S> {
    fn track<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<Set<Self::Name>>> + Send,
    {
        let peers = peers.into().map_peers(S::keyed);
        self.track_suites(index, peers)
    }
}

impl<N: Array, S: Suite> crate::Blocker for Oracle<N, S> {
    type Name = N;

    fn block(&mut self, public_key: Self::Name) -> Feedback {
        (self.send)(OracleMessage::Block { public_key })
    }

    fn blocked(&mut self) -> BlockedSubscription<Self::Name> {
        let (sender, receiver) = ring::channel(NZUsize!(1));
        let _ = (self.send)(OracleMessage::SubscribeBlocked { sender });
        receiver
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Manager as _;
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey, Signature},
    };
    use commonware_utils::{NZUsize, ordered::Set};

    type TestReceiver = mailbox::Receiver<Message<PublicKey, (), Signature>>;

    fn oracle(local: PublicKey, max_peers_per_set: usize) -> (Oracle<PublicKey, ()>, TestReceiver) {
        let (sender, receiver) = mailbox::new::<Message<PublicKey, (), Signature>>(
            crate::utils::mocks::Metrics,
            NZUsize!(1),
        );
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
