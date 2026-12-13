//! Communicate with authenticated peers.
//!
//! # Status
//!
//! Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

use commonware_macros::{stability_mod, stability_scope};

stability_mod!(ALPHA, pub mod simulated);

stability_scope!(BETA {
    use commonware_actor::{Feedback, Unreliable};
    use commonware_runtime::{IoBuf, IoBufs};
    use commonware_stream::{Entry, Peers};
    use commonware_utils::{
        Array,
        channel::{mpsc, ring},
        ordered::{Map, Set},
    };
    use std::{
        error::Error as StdError, fmt::Debug, future::Future, num::NonZeroUsize,
        time::SystemTime,
    };

    mod sizing;
    pub mod authenticated;
    pub mod types;
    pub mod utils;

    pub use sizing::max_message_size;
    pub use types::{Address, Ingress};

    /// Tuple representing a message received from a given peer.
    ///
    /// This message is authenticated and adheres to the channel's configuration.
    pub type Message<N> = (N, IoBuf);

    /// Alias for identifying communication channels.
    pub type Channel = u64;

    /// Enum indicating the set of recipients to send a message to.
    #[derive(Clone, Debug)]
    pub enum Recipients<N: Array> {
        All,
        Some(Vec<N>),
        One(N),
    }

    impl<N: Array> Recipients<N> {
        /// Adds the recipients in `other` to `self`.
        ///
        /// [`Recipients::All`] absorbs any other set. Two equal [`Recipients::One`] remain
        /// [`Recipients::One`]. All other explicit unions become [`Recipients::Some`] with
        /// sorted, deduplicated peers, including when the result is empty.
        pub fn union_with(&mut self, other: Self) {
            match (&mut *self, other) {
                (Self::All, _) => return,
                (_, Self::All) => {
                    *self = Self::All;
                    return;
                }
                (Self::One(left), Self::One(right)) if *left == right => return,
                (Self::One(left), Self::One(right)) => {
                    *self = Self::Some(vec![left.clone(), right]);
                }
                (Self::Some(peers), Self::One(peer)) => peers.push(peer),
                (Self::One(peer), Self::Some(mut peers)) => {
                    peers.push(peer.clone());
                    *self = Self::Some(peers);
                }
                (Self::Some(peers), Self::Some(more)) => peers.extend(more),
            }
            if let Self::Some(peers) = self {
                peers.sort_unstable();
                peers.dedup();
            }
        }
    }

    /// Interface for sending messages to a set of recipients without rate-limiting restrictions.
    pub trait UnlimitedSender: Clone + Send + Sync + 'static {
        /// Type that names each recipient.
        type Name: Array;

        /// Sends a message to a set of recipients.
        ///
        /// # Offline Recipients
        ///
        /// If a recipient is offline at the time a message is sent, the message
        /// will be dropped. It is up to the application to handle retries (if
        /// necessary).
        ///
        /// # Panics
        ///
        /// Panics if `message` exceeds the sender's configured maximum application payload size.
        ///
        /// # Returns
        ///
        /// Feedback from submitting the message for delivery.
        /// [`Unreliable`] indicates that local submission may be rejected under backpressure.
        /// [`Feedback::accepted`] does not guarantee that the recipient will receive the message.
        fn send(
            &mut self,
            recipients: Recipients<Self::Name>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Unreliable<Feedback>;
    }

    /// Interface for constructing a [`CheckedSender`] from a set of [`Recipients`],
    /// filtering out any that are currently rate-limited.
    pub trait LimitedSender: Clone + Send + Sync + 'static {
        /// Type that names each recipient.
        type Name: Array;

        /// The type of [`CheckedSender`] returned after checking recipients.
        type Checked<'a>: CheckedSender<Name = Self::Name>
        where
            Self: 'a;

        /// Checks which recipients are within their rate limit and returns a
        /// [`CheckedSender`] for sending to them.
        ///
        /// # Rate Limiting
        ///
        /// Recipients that exceed their rate limit will be filtered out. The
        /// returned [`CheckedSender`] will only send to non-limited recipients.
        ///
        /// # Returns
        ///
        /// A [`CheckedSender`] containing only the recipients that are not
        /// currently rate-limited, or an error with the earliest instant at which
        /// all recipients will be available if all are rate-limited.
        fn check(
            &mut self,
            recipients: Recipients<Self::Name>,
        ) -> Result<Self::Checked<'_>, SystemTime>;
    }

    /// Interface for sending messages to [`Recipients`] that are not currently rate-limited.
    pub trait CheckedSender: Send {
        /// Type that names each peer in [`Recipients`].
        type Name: Array;

        /// Returns the recipients retained by the check.
        fn recipients(&self) -> Vec<Self::Name>;

        /// Sends a message to the pre-checked recipients.
        ///
        /// # Offline Recipients
        ///
        /// If a recipient is offline at the time a message is sent, the message
        /// will be dropped. It is up to the application to handle retries (if
        /// necessary).
        ///
        /// # Panics
        ///
        /// Panics if `message` exceeds the sender's configured maximum application payload size.
        ///
        /// # Returns
        ///
        /// Feedback from submitting the message for delivery.
        /// [`Unreliable`] indicates that local submission may be rejected under backpressure.
        /// [`Feedback::accepted`] does not guarantee that the recipient will receive the message.
        fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback>;
    }

    /// Interface for sending messages to a set of recipients.
    pub trait Sender: LimitedSender {
        /// Sends a message to a set of recipients.
        ///
        /// # Offline Recipients
        ///
        /// If a recipient is offline at the time a message is sent, the message
        /// will be dropped. It is up to the application to handle retries (if
        /// necessary).
        ///
        /// # Rate Limiting
        ///
        /// Recipients that exceed their rate limit will be skipped. The message is
        /// still sent to non-limited recipients.
        ///
        /// # Panics
        ///
        /// Panics if `message` exceeds the sender's configured maximum application payload size.
        ///
        /// # Returns
        ///
        /// The recipients we will attempt to send to. Returns an
        /// empty list if all recipients are rate-limited, the sender has closed, or the send is
        /// not accepted.
        fn send(
            &mut self,
            recipients: Recipients<Self::Name>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Vec<Self::Name> {
            self.check(recipients).map_or_else(
                |_| Vec::new(),
                |checked_sender| {
                    let recipients = checked_sender.recipients();
                    let feedback = checked_sender.send(message, priority);
                    if feedback.accepted() {
                        recipients
                    } else {
                        Vec::new()
                    }
                },
            )
        }
    }

    // Blanket implementation of `Sender` for all `LimitedSender`s.
    impl<S: LimitedSender> Sender for S {}

    /// Interface for receiving messages from arbitrary recipients.
    pub trait Receiver: Debug + Send + 'static {
        /// Error that can occur when receiving a message.
        type Error: StdError + Send + Sync;

        /// Type that names each recipient.
        type Name: Array;

        /// Receive a message from an arbitrary recipient.
        fn recv(
            &mut self,
        ) -> impl Future<Output = Result<Message<Self::Name>, Self::Error>> + Send;

        /// Returns how many messages this receiver holds before it may drop arrivals.
        ///
        /// A consumer that queues messages behind this receiver should hold at least this many,
        /// so that whatever bounds a peer's share of the channel also bounds its share of the
        /// consumer's queue.
        fn capacity(&self) -> NonZeroUsize;
    }

    /// Notification sent to subscribers when a peer set changes.
    #[derive(Clone, Debug)]
    pub struct PeerSetUpdate<N: Array> {
        /// The index of the peer set that changed.
        pub index: u64,
        /// The primary and secondary peers in the new set.
        pub latest: TrackedPeers<Set<N>>,
        /// Union of primary and secondary peers across all tracked peer sets.
        pub all: TrackedPeers<Set<N>>,
    }

    /// Alias for the subscription type returned by [`Provider::subscribe`].
    pub type PeerSetSubscription<N> = mpsc::UnboundedReceiver<PeerSetUpdate<N>>;

    /// Alias for the subscription type returned by [`Blocker::blocked`].
    ///
    /// Each value is the full set of peers this node currently blocks.
    pub type BlockedSubscription<N> = ring::Receiver<Set<N>>;

    /// Primary and secondary peers registered for a peer set.
    ///
    /// `T` is the per-tier collection, such as [`Set<N>`] for peer names alone or [`Map<N, V>`]
    /// when each peer carries an [Address], a key, a handshake suite, or some of them.
    ///
    /// The same peer may appear in both `primary` and `secondary`. Trackers deduplicate
    /// overlapping peers, storing them as primary only.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct TrackedPeers<T> {
        /// Peers eligible for primary-only policies.
        pub primary: T,
        /// Peers eligible for secondary-only policies.
        pub secondary: T,
    }

    impl<T> TrackedPeers<T> {
        pub const fn new(primary: T, secondary: T) -> Self {
            Self { primary, secondary }
        }

        pub fn primary(primary: T) -> Self
        where
            T: Default,
        {
            Self::new(primary, T::default())
        }
    }

    impl<N: Array> TrackedPeers<Set<N>> {
        /// Returns the deduplicated union of primary and secondary peers.
        pub fn union(self) -> Set<N> {
            Set::from_iter_dedup(self.primary.into_iter().chain(self.secondary))
        }

        /// Associates each peer with the value returned by `f`.
        pub(crate) fn map_peers<V>(self, mut f: impl FnMut(&N) -> V) -> TrackedPeers<Map<N, V>> {
            let to_map = |peers: Set<N>, f: &mut dyn FnMut(&N) -> V| {
                let values = peers.iter().map(f).collect();
                Map::from_parts(peers, values).expect("peer count must match value count")
            };
            TrackedPeers::new(to_map(self.primary, &mut f), to_map(self.secondary, &mut f))
        }
    }

    impl<N: Array, V> TrackedPeers<Map<N, V>> {
        /// Replaces what is registered for each peer with the result of `f`.
        pub(crate) fn map<W>(self, mut f: impl FnMut(&N, V) -> W) -> TrackedPeers<Map<N, W>> {
            TrackedPeers::new(
                self.primary.map_values_into(&mut f),
                self.secondary.map_values_into(&mut f),
            )
        }
    }

    impl<N: Array> From<Set<N>> for TrackedPeers<Set<N>> {
        fn from(primary: Set<N>) -> Self {
            Self::primary(primary)
        }
    }

    impl<N: Array, V> From<Map<N, V>> for TrackedPeers<Map<N, V>> {
        fn from(primary: Map<N, V>) -> Self {
            Self::primary(primary)
        }
    }

    /// A peer set as [Manager::track] takes it: its primary and secondary peers, each with the
    /// suite the network connects to it under. It is the immutable record of one ID.
    ///
    /// A network without suites (`Suite = ()`) takes the names alone, as a [`Set<N>`] of primary
    /// peers or a [TrackedPeers] of sets. A network with suites takes the peers bound to one
    /// registry entry ([Entry::peers]), and the entry makes the suite of every peer from the key
    /// the set gives it. A set therefore cannot mix entries, and there is no way to pass a suite
    /// per peer:
    ///
    /// ```text
    ///   entry                       peers                            suite of each peer
    ///   named (label for a key)     Map<N, Key> or TrackedPeers      entry.suite(key)
    ///   keyed (name is the key)     Set<N> or TrackedPeers           entry.suite(&())
    /// ```
    ///
    /// # Examples
    ///
    /// A named entry takes the key of each peer, and a keyed entry takes names alone:
    ///
    /// ```
    /// use commonware_cryptography::{ChaCha20Poly1305, ed25519};
    /// use commonware_p2p::{Manager, TrackedPeers};
    /// use commonware_stream::{Entry as _, SakeCups, SakeCupsSuite, cups, sake};
    /// use commonware_utils::ordered::{Map, Set};
    ///
    /// type Name = ed25519::PublicKey;
    ///
    /// fn track<M: Manager<Name = Name, Suite = SakeCupsSuite>>(
    ///     oracle: &mut M,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     keys: Map<Name, ed25519::PublicKey>,
    ///     names: Set<Name>,
    /// ) {
    ///     let named =
    ///         handshake.named::<ed25519::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
    ///     oracle.track(9, named.peers(keys));
    ///
    ///     let legacy = handshake.keyed::<ed25519::PublicKey, _>(
    ///         sake::X25519,
    ///         sake::Legacy::V1,
    ///         cups::Version::V1,
    ///     );
    ///     oracle.track(10, legacy.peers(TrackedPeers::new(names.clone(), Set::default())));
    ///     oracle.track(11, legacy.peers(names));
    /// }
    /// ```
    ///
    /// # Sets that do not compile
    ///
    /// Each block that fails to compile follows a block that compiles and differs from it only in
    /// the cause of the failure.
    ///
    /// The keys of a set are of the key type of its entry, so a set cannot give its peers keys of
    /// two types:
    ///
    /// ```
    /// # use commonware_cryptography::{ChaCha20Poly1305, ed25519};
    /// # use commonware_p2p::Manager;
    /// # use commonware_stream::{Entry as _, SakeCups, SakeCupsSuite, cups, sake};
    /// # use commonware_utils::ordered::{Map, Set};
    /// # type Name = ed25519::PublicKey;
    /// fn track<M: Manager<Name = Name, Suite = SakeCupsSuite>>(
    ///     oracle: &mut M,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     keys: Map<Name, ed25519::PublicKey>,
    /// ) {
    ///     let named =
    ///         handshake.named::<ed25519::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
    ///     oracle.track(9, named.peers(keys));
    /// }
    /// ```
    ///
    /// ```compile_fail,E0271
    /// # use commonware_cryptography::{
    /// #     ChaCha20Poly1305, ed25519, secp256r1::standard as secp256r1,
    /// # };
    /// # use commonware_p2p::Manager;
    /// # use commonware_stream::{Entry as _, SakeCups, SakeCupsSuite, cups, sake};
    /// # use commonware_utils::ordered::{Map, Set};
    /// # type Name = ed25519::PublicKey;
    /// fn track<M: Manager<Name = Name, Suite = SakeCupsSuite>>(
    ///     oracle: &mut M,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     keys: Map<Name, secp256r1::PublicKey>,
    /// ) {
    ///     let named =
    ///         handshake.named::<ed25519::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
    ///     oracle.track(9, named.peers(keys));
    /// }
    /// ```
    ///
    /// A keyed entry takes names alone, as the name of each peer is its key:
    ///
    /// ```
    /// # use commonware_cryptography::{ChaCha20Poly1305, ed25519};
    /// # use commonware_p2p::Manager;
    /// # use commonware_stream::{Entry as _, SakeCups, SakeCupsSuite, cups, sake};
    /// # use commonware_utils::ordered::{Map, Set};
    /// # type Name = ed25519::PublicKey;
    /// fn track<M: Manager<Name = Name, Suite = SakeCupsSuite>>(
    ///     oracle: &mut M,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     names: Set<Name>,
    /// ) {
    ///     let legacy = handshake.keyed::<ed25519::PublicKey, _>(
    ///         sake::X25519,
    ///         sake::Legacy::V1,
    ///         cups::Version::V1,
    ///     );
    ///     oracle.track(10, legacy.peers(names));
    /// }
    /// ```
    ///
    /// ```compile_fail,E0271
    /// # use commonware_cryptography::{ChaCha20Poly1305, ed25519};
    /// # use commonware_p2p::Manager;
    /// # use commonware_stream::{Entry as _, SakeCups, SakeCupsSuite, cups, sake};
    /// # use commonware_utils::ordered::{Map, Set};
    /// # type Name = ed25519::PublicKey;
    /// fn track<M: Manager<Name = Name, Suite = SakeCupsSuite>>(
    ///     oracle: &mut M,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     keys: Map<Name, ed25519::PublicKey>,
    /// ) {
    ///     let legacy = handshake.keyed::<ed25519::PublicKey, _>(
    ///         sake::X25519,
    ///         sake::Legacy::V1,
    ///         cups::Version::V1,
    ///     );
    ///     oracle.track(10, legacy.peers(keys));
    /// }
    /// ```
    ///
    /// A network with suites takes the peers of a set bound to an entry, never a suite per peer:
    ///
    /// ```
    /// # use commonware_cryptography::{ChaCha20Poly1305, ed25519};
    /// # use commonware_p2p::Manager;
    /// # use commonware_stream::{Entry as _, SakeCups, SakeCupsSuite, cups, sake};
    /// # use commonware_utils::ordered::{Map, Set};
    /// # type Name = ed25519::PublicKey;
    /// fn track<M: Manager<Name = Name, Suite = SakeCupsSuite>>(
    ///     oracle: &mut M,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     keys: Map<Name, ed25519::PublicKey>,
    /// ) {
    ///     let named =
    ///         handshake.named::<ed25519::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
    ///     oracle.track(9, named.peers(keys));
    /// }
    /// ```
    ///
    /// ```compile_fail,E0277
    /// # use commonware_cryptography::{ChaCha20Poly1305, ed25519};
    /// # use commonware_p2p::Manager;
    /// # use commonware_stream::{Entry as _, SakeCups, SakeCupsSuite, cups, sake};
    /// # use commonware_utils::ordered::{Map, Set};
    /// # type Name = ed25519::PublicKey;
    /// fn track<M: Manager<Name = Name, Suite = SakeCupsSuite>>(
    ///     oracle: &mut M,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     suites: Map<Name, SakeCupsSuite>,
    /// ) {
    ///     oracle.track(9, suites);
    /// }
    /// ```
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PeerSet<N: Array, S> {
        peers: TrackedPeers<Map<N, S>>,
    }

    impl<N: Array, S> PeerSet<N, S> {
        /// Returns the peer set with the suite of each peer as given.
        pub(crate) const fn from_suites(peers: TrackedPeers<Map<N, S>>) -> Self {
            Self { peers }
        }

        /// Returns the primary and secondary peers, each with its suite.
        pub fn into_inner(self) -> TrackedPeers<Map<N, S>> {
            self.peers
        }
    }

    impl<N: Array> From<Set<N>> for PeerSet<N, ()> {
        fn from(primary: Set<N>) -> Self {
            TrackedPeers::primary(primary).into()
        }
    }

    impl<N: Array> From<TrackedPeers<Set<N>>> for PeerSet<N, ()> {
        fn from(peers: TrackedPeers<Set<N>>) -> Self {
            Self::from_suites(peers.map_peers(|_| ()))
        }
    }

    impl<N: Array, E: Entry> From<Peers<E, Map<N, E::Key>>> for PeerSet<N, E::Suite> {
        fn from(peers: Peers<E, Map<N, E::Key>>) -> Self {
            let (entry, primary) = peers.into_parts();
            entry.peers(TrackedPeers::primary(primary)).into()
        }
    }

    impl<N: Array, E: Entry> From<Peers<E, TrackedPeers<Map<N, E::Key>>>> for PeerSet<N, E::Suite> {
        fn from(peers: Peers<E, TrackedPeers<Map<N, E::Key>>>) -> Self {
            let (entry, peers) = peers.into_parts();
            Self::from_suites(peers.map(|_, key| entry.suite(&key)))
        }
    }

    impl<N: Array, E: Entry<Key = ()>> From<Peers<E, Set<N>>> for PeerSet<N, E::Suite> {
        fn from(peers: Peers<E, Set<N>>) -> Self {
            let (entry, primary) = peers.into_parts();
            entry.peers(TrackedPeers::primary(primary)).into()
        }
    }

    impl<N: Array, E: Entry<Key = ()>> From<Peers<E, TrackedPeers<Set<N>>>>
        for PeerSet<N, E::Suite>
    {
        fn from(peers: Peers<E, TrackedPeers<Set<N>>>) -> Self {
            let (entry, peers) = peers.into_parts();
            Self::from_suites(peers.map_peers(|_| entry.suite(&())))
        }
    }

    /// A peer set as [AddressableManager::track] takes it: its primary and secondary peers, each
    /// with its [Address] and the suite the network connects to it under.
    ///
    /// It is built as [PeerSet] is, with the address of each peer next to its key:
    ///
    /// ```text
    ///   entry                       peers                                       suite of each peer
    ///   none (Suite = ())           Map<N, Address> or TrackedPeers             ()
    ///   named (label for a key)     Map<N, (Address, Key)> or TrackedPeers      entry.suite(key)
    ///   keyed (name is the key)     Map<N, Address> or TrackedPeers             entry.suite(&())
    /// ```
    ///
    /// # Examples
    ///
    /// ```
    /// use commonware_cryptography::{ChaCha20Poly1305, ed25519};
    /// use commonware_p2p::{Address, AddressableManager};
    /// use commonware_stream::{Entry as _, SakeCups, SakeCupsSuite, cups, sake};
    /// use commonware_utils::ordered::Map;
    ///
    /// type Name = ed25519::PublicKey;
    ///
    /// fn track<M: AddressableManager<Name = Name, Suite = SakeCupsSuite>>(
    ///     oracle: &mut M,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     keys: Map<Name, (Address, ed25519::PublicKey)>,
    ///     addresses: Map<Name, Address>,
    /// ) {
    ///     let named =
    ///         handshake.named::<ed25519::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
    ///     oracle.track(9, named.peers(keys));
    ///
    ///     let legacy = handshake.keyed::<ed25519::PublicKey, _>(
    ///         sake::X25519,
    ///         sake::Legacy::V1,
    ///         cups::Version::V1,
    ///     );
    ///     oracle.track(10, legacy.peers(addresses));
    /// }
    /// ```
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AddressedPeerSet<N: Array, S> {
        peers: TrackedPeers<Map<N, (Address, S)>>,
    }

    impl<N: Array, S> AddressedPeerSet<N, S> {
        /// Returns the peer set with the address and suite of each peer as given.
        pub(crate) const fn from_suites(peers: TrackedPeers<Map<N, (Address, S)>>) -> Self {
            Self { peers }
        }

        /// Returns the primary and secondary peers, each with its address and suite.
        pub fn into_inner(self) -> TrackedPeers<Map<N, (Address, S)>> {
            self.peers
        }
    }

    impl<N: Array> From<Map<N, Address>> for AddressedPeerSet<N, ()> {
        fn from(primary: Map<N, Address>) -> Self {
            TrackedPeers::primary(primary).into()
        }
    }

    impl<N: Array> From<TrackedPeers<Map<N, Address>>> for AddressedPeerSet<N, ()> {
        fn from(peers: TrackedPeers<Map<N, Address>>) -> Self {
            Self::from_suites(peers.map(|_, address| (address, ())))
        }
    }

    impl<N: Array, E: Entry> From<Peers<E, Map<N, (Address, E::Key)>>>
        for AddressedPeerSet<N, E::Suite>
    {
        fn from(peers: Peers<E, Map<N, (Address, E::Key)>>) -> Self {
            let (entry, primary) = peers.into_parts();
            entry.peers(TrackedPeers::primary(primary)).into()
        }
    }

    impl<N: Array, E: Entry> From<Peers<E, TrackedPeers<Map<N, (Address, E::Key)>>>>
        for AddressedPeerSet<N, E::Suite>
    {
        fn from(peers: Peers<E, TrackedPeers<Map<N, (Address, E::Key)>>>) -> Self {
            let (entry, peers) = peers.into_parts();
            Self::from_suites(peers.map(|_, (address, key)| (address, entry.suite(&key))))
        }
    }

    impl<N: Array, E: Entry<Key = ()>> From<Peers<E, Map<N, Address>>>
        for AddressedPeerSet<N, E::Suite>
    {
        fn from(peers: Peers<E, Map<N, Address>>) -> Self {
            let (entry, primary) = peers.into_parts();
            entry.peers(TrackedPeers::primary(primary)).into()
        }
    }

    impl<N: Array, E: Entry<Key = ()>> From<Peers<E, TrackedPeers<Map<N, Address>>>>
        for AddressedPeerSet<N, E::Suite>
    {
        fn from(peers: Peers<E, TrackedPeers<Map<N, Address>>>) -> Self {
            let (entry, peers) = peers.into_parts();
            Self::from_suites(peers.map(|_, address| (address, entry.suite(&()))))
        }
    }

    /// Interface for reading peer set information.
    pub trait Provider: Debug + Clone + Send + 'static {
        /// Type that names each peer.
        type Name: Array;

        /// Fetch the primary and secondary peers tracked at the given ID.
        fn peer_set(
            &mut self,
            id: u64,
        ) -> impl Future<Output = Option<TrackedPeers<Set<Self::Name>>>> + Send;

        /// Subscribe to notifications when new peer sets are added.
        ///
        /// Returns a receiver of [`PeerSetUpdate`] notifications. Each update's
        /// `latest` reflects how [`Manager::track`] stored the set: a peer listed in
        /// both roles appears only under `latest.primary`. The `all` field aggregates
        /// across tracked sets with the same rule (secondary excludes peers present as primary).
        fn subscribe(
            &mut self,
        ) -> impl Future<Output = PeerSetSubscription<Self::Name>> + Send;
    }

    /// Interface for managing peer set membership (where peer addresses are not known).
    pub trait Manager: Provider {
        /// Handshake suite registered for each peer.
        type Suite;

        /// Track a primary and secondary peer set with the given ID.
        ///
        /// The peer set ID passed to this function should be strictly managed, ideally matching the epoch
        /// of the consensus engine. It must be monotonically increasing as new peer sets are
        /// tracked.
        ///
        /// For good connectivity, all peers must track the same peer sets at the same ID.
        ///
        /// An ID is an immutable record. Every node registers the same members under it and, in a
        /// network with suites, the same registry entry and one key per peer. A key or entry
        /// change takes a new ID. A later ID may use an earlier entry or key again.
        ///
        /// Callers may pass either a set of primary peers or a [`TrackedPeers`] value containing
        /// both primary and secondary peers ([`PeerSet`]). A network with suites takes them bound
        /// to one registry entry, which gives each peer its [`Suite`](Self::Suite):
        ///
        /// ```text
        ///   let legacy = handshake.keyed::<ed25519::PublicKey, _>(
        ///       X25519, sake::Legacy::V1, cups::Version::V1,
        ///   );
        ///   oracle.track(7, legacy.peers(names));    // names only: the name is the key
        ///   let fn_dsa = handshake.named::<fn_dsa::PublicKey, _>(MlKem768, 1, cups::Version::V1);
        ///   oracle.track(9, fn_dsa.peers(keys));     // keys: Map<Name, Key>
        /// ```
        ///
        /// A component written for a network without suites drives a network whose peers all
        /// run one keyed entry through [`FixedEntry`]:
        ///
        /// ```text
        ///   let mut fixed = FixedEntry::new(oracle, legacy);
        ///   fixed.track(7, names);                   // oracle.track(7, legacy.peers(names))
        /// ```
        ///
        /// The types make every set use one entry and give each peer one key. A node holds all of
        /// its keys from the start, and a key serves every entry of its key type and KEM. Caller
        /// errors that remain:
        ///
        /// - An entry the node was not started with panics when the application creates it from
        ///   its handshake. An entry value belongs to the node whose handshake created it.
        /// - Two entries that share a scheme byte make the application's registry inconsistent.
        ///   Nothing detects it.
        /// - A set that names a key the node does not hold never panics. Only the handshakes and
        ///   signatures that need that key fail.
        /// - Peers never named together in a tracked set have no assurance of connecting.
        ///
        /// The network keeps no peer set across a restart. After a restart, the application
        /// registers the sets it tracks again.
        ///
        /// Overlapping keys in [`TrackedPeers`] are allowed; they are deduplicated as primary only.
        ///
        /// ## Active Peers
        ///
        /// The most recently registered peer set (highest ID) is considered the
        /// active set. Implementations use the active set to decide which peers to
        /// maintain connections with and which to disconnect from.
        ///
        /// ## Primary vs Secondary Peers
        ///
        /// In p2p networks, there are often two tiers of peers: ones that help "drive progress" and ones that want to
        /// "follow that progress" (but not contribute to it). We call the former "primary" and the latter "secondary".
        /// When both are tracked, mechanisms favor "primary" peers but continue to replicate data to "secondary" peers (
        /// often both gossiping data to them and answering requests from them).
        fn track<R>(&mut self, id: u64, peers: R) -> Feedback
        where
            R: Into<PeerSet<Self::Name, Self::Suite>> + Send;
    }

    /// Interface for managing peer set membership (where peer addresses are known).
    pub trait AddressableManager: Provider {
        /// Handshake suite registered for each peer.
        type Suite;

        /// Track a primary peer set and secondary peers with the given ID.
        ///
        /// The peer set ID passed to this function should be strictly managed, ideally matching the epoch
        /// of the consensus engine. It must be monotonically increasing as new peer sets are
        /// tracked.
        ///
        /// For good connectivity, all peers must track the same peer sets at the same ID.
        ///
        /// An ID is an immutable record. Every node registers the same members under it and, in a
        /// network with suites, the same registry entry and one key per peer. A key or entry
        /// change takes a new ID. A later ID may use an earlier entry or key again.
        ///
        /// Callers may pass either a map of primary peers or a [`TrackedPeers`] value containing
        /// both primary and secondary peers, pairing each peer with its [`Address`]
        /// ([`AddressedPeerSet`]). A network with suites takes them bound to one registry entry,
        /// which gives each peer its [`Suite`](Self::Suite):
        ///
        /// ```text
        ///   let legacy = handshake.keyed::<ed25519::PublicKey, _>(
        ///       X25519, sake::Legacy::V1, cups::Version::V1,
        ///   );
        ///   oracle.track(7, legacy.peers(addresses)); // addresses: Map<Name, Address>
        ///   let fn_dsa = handshake.named::<fn_dsa::PublicKey, _>(MlKem768, 1, cups::Version::V1);
        ///   oracle.track(9, fn_dsa.peers(keys));     // keys: Map<Name, (Address, Key)>
        /// ```
        ///
        /// A component written for a network without suites drives a network whose peers all
        /// run one keyed entry through [`FixedEntry`]:
        ///
        /// ```text
        ///   let mut fixed = FixedEntry::new(oracle, legacy);
        ///   fixed.track(7, addresses);               // oracle.track(7, legacy.peers(addresses))
        /// ```
        ///
        /// The types make every set use one entry and give each peer one key. A node holds all of
        /// its keys from the start, and a key serves every entry of its key type and KEM. Caller
        /// errors that remain:
        ///
        /// - An entry the node was not started with panics when the application creates it from
        ///   its handshake. An entry value belongs to the node whose handshake created it.
        /// - Two entries that share a scheme byte make the application's registry inconsistent.
        ///   Nothing detects it.
        /// - A set that names a key the node does not hold never panics. Only the handshakes and
        ///   signatures that need that key fail.
        /// - Peers never named together in a tracked set have no assurance of connecting.
        ///
        /// The network keeps no peer set across a restart. After a restart, the application
        /// registers the sets it tracks again.
        ///
        /// A peer in both roles is stored as primary. See [`TrackedPeers`].
        ///
        /// ## Active Peers
        ///
        /// The most recently registered peer set (highest ID) is considered the
        /// active set. Implementations use the active set to decide which peers to
        /// maintain connections with and which to disconnect from.
        ///
        /// ## Primary vs Secondary Peers
        ///
        /// In p2p networks, there are often two tiers of peers: ones that help "drive progress" and ones that want to
        /// "follow that progress" (but not contribute to it). We call the former "primary" and the latter "secondary".
        /// When both are tracked, mechanisms favor "primary" peers but continue to replicate data to "secondary" peers (
        /// often both gossiping data to them and answering requests from them).
        fn track<R>(&mut self, id: u64, peers: R) -> Feedback
        where
            R: Into<AddressedPeerSet<Self::Name, Self::Suite>> + Send;

        /// Update addresses for multiple peers without creating a new peer set.
        ///
        /// For each primary or secondary peer with a changed address:
        /// - Any existing connection to the peer is severed (it was on the old IP)
        /// - The listener's allowed IPs are updated to reflect the new egress IP
        /// - Future connections will use the new address
        fn overwrite(&mut self, peers: Map<Self::Name, Address>) -> Feedback;
    }

    /// Interface for blocking other peers.
    pub trait Blocker: Clone + Send + 'static {
        /// Type that names each peer.
        type Name: Array;

        /// Block a peer, disconnecting them if currently connected and preventing future connections.
        fn block(&mut self, peer: Self::Name) -> Feedback;

        /// Subscribe to the set of peers this node currently blocks.
        ///
        /// The subscription yields the current set once the request is processed,
        /// then a new set whenever a peer is blocked or unblocked. An unread set is
        /// replaced by the next one, so a reader always sees the latest state.
        fn blocked(&mut self) -> BlockedSubscription<Self::Name>;
    }

    /// A peer manager that registers every peer set under one registry entry.
    ///
    /// It holds the oracle of a network with suites and an [Entry] under which the name of a
    /// peer is its key (`Key = ()`). It is a [Manager] and an [AddressableManager] without
    /// suites (`Suite = ()`), so a component written for a network without suites drives a
    /// network whose peers all run that entry:
    ///
    /// ```text
    ///   fixed.track(id, peers)   =   oracle.track(id, entry.peers(peers))
    /// ```
    ///
    /// Primary and secondary peers keep their roles. Every other call goes to the oracle
    /// unchanged. An entry that gives each peer a key needs that key with every set, so it does
    /// not fit.
    ///
    /// # Examples
    ///
    /// ```
    /// use commonware_cryptography::{ChaCha20Poly1305, ed25519};
    /// use commonware_p2p::{FixedEntry, Manager, authenticated::discovery};
    /// use commonware_stream::{SakeCups, SakeCupsSuite, cups, sake};
    /// use commonware_utils::ordered::Set;
    ///
    /// type Name = ed25519::PublicKey;
    ///
    /// // A component that knows no suites.
    /// fn activate<M: Manager<Name = Name, Suite = ()>>(manager: &mut M, names: Set<Name>) {
    ///     manager.track(7, names);
    /// }
    ///
    /// fn run(
    ///     oracle: discovery::Oracle<Name, SakeCupsSuite>,
    ///     handshake: &SakeCups<Name, ChaCha20Poly1305>,
    ///     names: Set<Name>,
    /// ) {
    ///     let legacy = handshake.keyed::<ed25519::PublicKey, _>(
    ///         sake::X25519,
    ///         sake::Legacy::V1,
    ///         cups::Version::V1,
    ///     );
    ///     activate(&mut FixedEntry::new(oracle, legacy), names);
    /// }
    /// ```
    #[derive(Clone, Debug)]
    pub struct FixedEntry<M, E> {
        manager: M,
        entry: E,
    }

    impl<M, E> FixedEntry<M, E> {
        /// Returns a manager that registers every peer set of `manager` under `entry`.
        pub const fn new(manager: M, entry: E) -> Self {
            Self { manager, entry }
        }
    }

    impl<M: Provider, E: Entry + Debug> Provider for FixedEntry<M, E> {
        type Name = M::Name;

        fn peer_set(
            &mut self,
            id: u64,
        ) -> impl Future<Output = Option<TrackedPeers<Set<Self::Name>>>> + Send {
            self.manager.peer_set(id)
        }

        fn subscribe(
            &mut self,
        ) -> impl Future<Output = PeerSetSubscription<Self::Name>> + Send {
            self.manager.subscribe()
        }
    }

    impl<M: Blocker, E: Entry> Blocker for FixedEntry<M, E> {
        type Name = M::Name;

        fn block(&mut self, peer: Self::Name) -> Feedback {
            #[allow(
                clippy::disallowed_methods,
                reason = "forwards a block the caller already logged through block!"
            )]
            self.manager.block(peer)
        }

        fn blocked(&mut self) -> BlockedSubscription<Self::Name> {
            self.manager.blocked()
        }
    }

    impl<M, E> Manager for FixedEntry<M, E>
    where
        M: Manager<Suite = E::Suite>,
        E: Entry<Key = ()> + Debug,
    {
        type Suite = ();

        fn track<R>(&mut self, id: u64, peers: R) -> Feedback
        where
            R: Into<PeerSet<Self::Name, Self::Suite>> + Send,
        {
            let peers = peers.into().into_inner();
            let peers = TrackedPeers::new(peers.primary.into_keys(), peers.secondary.into_keys());
            self.manager.track(id, self.entry.peers(peers))
        }
    }

    impl<M, E> AddressableManager for FixedEntry<M, E>
    where
        M: AddressableManager<Suite = E::Suite>,
        E: Entry<Key = ()> + Debug,
    {
        type Suite = ();

        fn track<R>(&mut self, id: u64, peers: R) -> Feedback
        where
            R: Into<AddressedPeerSet<Self::Name, Self::Suite>> + Send,
        {
            let peers = peers.into().into_inner().map(|_, (address, ())| address);
            self.manager.track(id, self.entry.peers(peers))
        }

        fn overwrite(&mut self, peers: Map<Self::Name, Address>) -> Feedback {
            self.manager.overwrite(peers)
        }
    }
});

/// Logs a warning and blocks a peer in a single call.
///
/// This macro combines a [`tracing::warn!`] with a [`Blocker::block`] call
/// to ensure consistent logging at every block site. The peer is always
/// included as a `peer` field in the log output.
///
/// # Examples
///
/// ```ignore
/// block!(self.blocker, sender, "invalid message");
/// block!(self.blocker, sender, ?err, "invalid ack signature");
/// block!(self.blocker, sender, %view, "blocking peer for epoch mismatch");
/// ```
#[cfg(not(any(
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // BETA
#[macro_export]
macro_rules! block {
    ($blocker:expr, $peer:expr, $($arg:tt)+) => {
        let peer = $peer;
        tracing::warn!(peer = ?peer, $($arg)+);
        #[allow(clippy::disallowed_methods)]
        $blocker.block(peer)
    };
}

/// Block a peer without logging.
#[allow(
    clippy::disallowed_methods,
    reason = "test helper that bypasses the block! macro"
)]
#[cfg(test)]
pub fn block_peer<B: Blocker>(blocker: &mut B, peer: B::Name) -> Feedback {
    blocker.block(peer)
}

#[cfg(test)]
mod tests {
    use super::Recipients;
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use rstest::{fixture, rstest};
    use std::collections::BTreeSet;

    #[fixture]
    fn recipients() -> [Recipients<PublicKey>; 5] {
        let a = PrivateKey::from_seed(1).public_key();
        let b = PrivateKey::from_seed(2).public_key();
        [
            Recipients::All,
            Recipients::One(a.clone()),
            Recipients::One(b.clone()),
            Recipients::Some(Vec::new()),
            Recipients::Some(vec![a.clone(), b, a]),
        ]
    }

    #[rstest]
    fn recipient_unions(
        recipients: [Recipients<PublicKey>; 5],
        #[values(0, 1, 2, 3, 4)] left: usize,
        #[values(0, 1, 2, 3, 4)] right: usize,
    ) {
        let (left, right) = (&recipients[left], &recipients[right]);
        let mut merged = left.clone();
        merged.union_with(right.clone());
        if matches!(left, Recipients::All) || matches!(right, Recipients::All) {
            assert!(matches!(merged, Recipients::All));
            return;
        }
        let equal_ones =
            matches!((left, right), (Recipients::One(l), Recipients::One(r)) if l == r);
        assert_eq!(
            matches!(merged, Recipients::One(_)),
            equal_ones,
            "only two equal One recipients may stay One"
        );
        let mut expected = BTreeSet::new();
        for recipients in [left, right] {
            match recipients {
                Recipients::One(peer) => {
                    expected.insert(peer.clone());
                }
                Recipients::Some(peers) => expected.extend(peers.iter().cloned()),
                Recipients::All => unreachable!(),
            }
        }
        let actual = match merged {
            Recipients::One(peer) => vec![peer],
            Recipients::Some(peers) => peers,
            Recipients::All => panic!("explicit recipients must stay explicit"),
        };
        assert_eq!(actual, expected.into_iter().collect::<Vec<_>>());
    }
}
