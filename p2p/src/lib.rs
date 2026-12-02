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
    use commonware_cryptography::PublicKey;
    use commonware_runtime::{IoBuf, IoBufs};
    use commonware_utils::{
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

    /// Tuple representing a message received from a given public key.
    ///
    /// This message is authenticated and adheres to the channel's configuration.
    pub type Message<P> = (P, IoBuf);

    /// Alias for identifying communication channels.
    pub type Channel = u64;

    /// Enum indicating the set of recipients to send a message to.
    #[derive(Clone, Debug)]
    pub enum Recipients<P: PublicKey> {
        All,
        Some(Vec<P>),
        One(P),
    }

    impl<P: PublicKey> Recipients<P> {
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
        /// Public key type used to identify recipients.
        type PublicKey: PublicKey;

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
            recipients: Recipients<Self::PublicKey>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Unreliable<Feedback>;
    }

    /// Interface for constructing a [`CheckedSender`] from a set of [`Recipients`],
    /// filtering out any that are currently rate-limited.
    pub trait LimitedSender: Clone + Send + Sync + 'static {
        /// Public key type used to identify recipients.
        type PublicKey: PublicKey;

        /// The type of [`CheckedSender`] returned after checking recipients.
        type Checked<'a>: CheckedSender<PublicKey = Self::PublicKey>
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
        /// Checking consumes no quota. Quota is consumed when
        /// [`CheckedSender::send`] submits a message to that recipient and the
        /// submission is accepted.
        ///
        /// # Returns
        ///
        /// A [`CheckedSender`] containing only the recipients that are not
        /// currently rate-limited, or an error with the earliest instant at which
        /// all recipients will be available if all are rate-limited.
        fn check(
            &mut self,
            recipients: Recipients<Self::PublicKey>,
        ) -> Result<Self::Checked<'_>, SystemTime>;
    }

    /// Outcome of a message submitted through a [`CheckedSender`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SendReceipt<P> {
        feedback: Unreliable<Feedback>,
        recipients: Vec<P>,
    }

    impl<P> SendReceipt<P> {
        /// Creates a receipt for a submission to `recipients` that produced `feedback`.
        ///
        /// `recipients` is discarded unless `feedback` is accepted, so a rejected or closed
        /// submission never reports recipients.
        pub fn new(feedback: Unreliable<Feedback>, mut recipients: Vec<P>) -> Self {
            if !feedback.accepted() {
                recipients.clear();
            }
            Self {
                feedback,
                recipients,
            }
        }

        /// Returns the feedback from submitting the message.
        pub const fn feedback(&self) -> Unreliable<Feedback> {
            self.feedback
        }

        /// Returns the recipients of the accepted submission.
        ///
        /// Empty if the submission was not accepted.
        pub fn recipients(&self) -> &[P] {
            &self.recipients
        }

        /// Consumes the receipt and returns the recipients of the accepted submission.
        ///
        /// Empty if the submission was not accepted.
        pub fn into_recipients(self) -> Vec<P> {
            self.recipients
        }
    }

    /// Interface for sending messages to [`Recipients`] that are not currently rate-limited.
    pub trait CheckedSender: Send {
        /// Public key type used to identify [`Recipients`].
        type PublicKey: PublicKey;

        /// Returns the recipients retained by the check.
        ///
        /// A send may reach fewer or different recipients. Use
        /// [`CheckedSender::send_with_receipt`] to learn the recipients of the submission.
        fn recipients(&self) -> Vec<Self::PublicKey>;

        /// Sends a message to the pre-checked recipients and reports to whom it was submitted.
        ///
        /// # Rate Limiting
        ///
        /// The rate limit is shared with every clone of the originating [`LimitedSender`].
        /// A pre-checked recipient whose rate limit was consumed through a clone since the
        /// check is skipped. The send proceeds with the remaining recipients; if all are
        /// skipped, it is rejected.
        ///
        /// Submission can hold a lock that all clones of the originating [`LimitedSender`] share.
        /// The [`UnlimitedSender`] that submits the message, and a payload destructor that runs
        /// during submission, must not call into those clones. This includes the destructor of a
        /// payload from an earlier submission.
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
        /// A [`SendReceipt`] with the feedback from submitting the message for delivery and,
        /// if the submission was accepted, the recipients it was submitted to.
        /// [`Unreliable`] indicates that local submission may be rejected under backpressure.
        /// [`Feedback::accepted`] does not guarantee that the recipient will receive the message.
        fn send_with_receipt(
            self,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> SendReceipt<Self::PublicKey>;

        /// Sends a message to the pre-checked recipients.
        ///
        /// Behaves like [`CheckedSender::send_with_receipt`], returning only its feedback.
        fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback>
        where
            Self: Sized,
        {
            self.send_with_receipt(message, priority).feedback()
        }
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
        /// Skips rate-limited recipients. The sender still attempts the remaining recipients. If
        /// all are skipped, the returned list is empty. The rule of
        /// [`CheckedSender::send_with_receipt`] for payload destructors applies.
        ///
        /// # Panics
        ///
        /// Panics if `message` exceeds the sender's configured maximum application payload size.
        ///
        /// # Returns
        ///
        /// The recipients of the accepted submission, which may differ from those that passed
        /// the rate-limit check. Returns an empty list if all recipients are rate-limited, the
        /// sender has closed, or the send is not accepted.
        fn send(
            &mut self,
            recipients: Recipients<Self::PublicKey>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Vec<Self::PublicKey> {
            self.check(recipients).map_or_else(
                |_| Vec::new(),
                |checked| checked.send_with_receipt(message, priority).into_recipients(),
            )
        }
    }

    // Blanket implementation of `Sender` for all `LimitedSender`s.
    impl<S: LimitedSender> Sender for S {}

    /// Interface for receiving messages from arbitrary recipients.
    pub trait Receiver: Debug + Send + 'static {
        /// Error that can occur when receiving a message.
        type Error: StdError + Send + Sync;

        /// Public key type used to identify recipients.
        type PublicKey: PublicKey;

        /// Receive a message from an arbitrary recipient.
        fn recv(
            &mut self,
        ) -> impl Future<Output = Result<Message<Self::PublicKey>, Self::Error>> + Send;

        /// Returns how many messages this receiver holds before it may drop arrivals.
        ///
        /// A consumer that queues messages behind this receiver should hold at least this many,
        /// so that whatever bounds a peer's share of the channel also bounds its share of the
        /// consumer's queue.
        fn capacity(&self) -> NonZeroUsize;
    }

    /// Notification sent to subscribers when a peer set changes.
    #[derive(Clone, Debug)]
    pub struct PeerSetUpdate<P: PublicKey> {
        /// The index of the peer set that changed.
        pub index: u64,
        /// The primary and secondary peers in the new set.
        pub latest: TrackedPeers<P>,
        /// Union of primary and secondary peers across all tracked peer sets.
        pub all: TrackedPeers<P>,
    }

    /// Alias for the subscription type returned by [`Provider::subscribe`].
    pub type PeerSetSubscription<P> = mpsc::UnboundedReceiver<PeerSetUpdate<P>>;

    /// Alias for the subscription type returned by [`Blocker::blocked`].
    ///
    /// Each value is the full set of peers this node currently blocks.
    pub type BlockedSubscription<P> = ring::Receiver<Set<P>>;

    /// Primary and secondary peers provided together to [`Manager::track`].
    ///
    /// The same public key may appear in both `primary` and `secondary`. [`Manager::track`]
    /// deduplicates overlapping keys, storing them as primary only.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TrackedPeers<P: PublicKey> {
        /// Peers eligible for primary-only policies.
        pub primary: Set<P>,
        /// Peers eligible for secondary-only policies.
        pub secondary: Set<P>,
    }

    impl<P: PublicKey> TrackedPeers<P> {
        pub const fn new(primary: Set<P>, secondary: Set<P>) -> Self {
            Self { primary, secondary }
        }

        pub fn primary(primary: Set<P>) -> Self {
            Self::new(primary, Set::default())
        }

        /// Returns the deduplicated union of primary and secondary peers.
        pub fn union(self) -> Set<P> {
            Set::from_iter_dedup(self.primary.into_iter().chain(self.secondary))
        }
    }

    impl<P: PublicKey> From<Set<P>> for TrackedPeers<P> {
        fn from(primary: Set<P>) -> Self {
            Self::primary(primary)
        }
    }

    impl<P: PublicKey> Default for TrackedPeers<P> {
        fn default() -> Self {
            Self::new(Set::default(), Set::default())
        }
    }

    /// Primary and secondary peers provided together to [`AddressableManager::track`].
    ///
    /// The same public key may appear in both maps. [`AddressableManager::track`]
    /// deduplicates overlapping keys, storing them as primary only.
    #[derive(Clone, Debug)]
    pub struct AddressableTrackedPeers<P: PublicKey> {
        /// Addresses for peers eligible for primary-only policies.
        pub primary: Map<P, Address>,
        /// Addresses for peers eligible for secondary-only policies.
        pub secondary: Map<P, Address>,
    }

    impl<P: PublicKey> AddressableTrackedPeers<P> {
        pub const fn new(primary: Map<P, Address>, secondary: Map<P, Address>) -> Self {
            Self { primary, secondary }
        }

        pub fn primary(primary: Map<P, Address>) -> Self {
            Self::new(primary, Map::default())
        }
    }

    impl<P: PublicKey> From<Map<P, Address>> for AddressableTrackedPeers<P> {
        fn from(primary: Map<P, Address>) -> Self {
            Self::primary(primary)
        }
    }

    /// Interface for reading peer set information.
    pub trait Provider: Debug + Clone + Send + 'static {
        /// Public key type used to identify peers.
        type PublicKey: PublicKey;

        /// Fetch the primary and secondary peers tracked at the given ID.
        fn peer_set(
            &mut self,
            id: u64,
        ) -> impl Future<Output = Option<TrackedPeers<Self::PublicKey>>> + Send;

        /// Subscribe to notifications when new peer sets are added.
        ///
        /// Returns a receiver of [`PeerSetUpdate`] notifications. Each update's
        /// `latest` reflects how [`Manager::track`] stored the set: a peer listed in
        /// both roles appears only under `latest.primary`. The `all` field aggregates
        /// across tracked sets with the same rule (secondary excludes keys present as primary).
        fn subscribe(
            &mut self,
        ) -> impl Future<Output = PeerSetSubscription<Self::PublicKey>> + Send;
    }

    /// Interface for managing peer set membership (where peer addresses are not known).
    pub trait Manager: Provider {
        /// Track a primary and secondary peer set with the given ID.
        ///
        /// The peer set ID passed to this function should be strictly managed, ideally matching the epoch
        /// of the consensus engine. It must be monotonically increasing as new peer sets are
        /// tracked.
        ///
        /// For good connectivity, all peers must track the same peer sets at the same ID.
        ///
        /// Callers may pass either a list of primary peers or a [`TrackedPeers`] value containing both primary and secondary peers.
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
            R: Into<TrackedPeers<Self::PublicKey>> + Send;
    }

    /// Interface for managing peer set membership (where peer addresses are known).
    pub trait AddressableManager: Provider {
        /// Track a primary peer set and secondary peers with the given ID.
        ///
        /// The peer set ID passed to this function should be strictly managed, ideally matching the epoch
        /// of the consensus engine. It must be monotonically increasing as new peer sets are
        /// tracked.
        ///
        /// For good connectivity, all peers must track the same peer sets at the same ID.
        ///
        /// Callers may pass either a list of primary peers or a [`AddressableTrackedPeers`] value containing
        /// both primary and secondary peers.
        ///
        /// The same key may appear in both maps; see [`AddressableTrackedPeers`].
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
            R: Into<AddressableTrackedPeers<Self::PublicKey>> + Send;

        /// Update addresses for multiple peers without creating a new peer set.
        ///
        /// For each primary or secondary peer with a changed address:
        /// - Any existing connection to the peer is severed (it was on the old IP)
        /// - The listener's allowed IPs are updated to reflect the new egress IP
        /// - Future connections will use the new address
        fn overwrite(&mut self, peers: Map<Self::PublicKey, Address>) -> Feedback;
    }

    /// Interface for blocking other peers.
    pub trait Blocker: Clone + Send + 'static {
        /// Public key type used to identify peers.
        type PublicKey: PublicKey;

        /// Block a peer, disconnecting them if currently connected and preventing future connections.
        fn block(&mut self, peer: Self::PublicKey) -> Feedback;

        /// Subscribe to the set of peers this node currently blocks.
        ///
        /// The subscription yields the current set once the request is processed,
        /// then a new set whenever a peer is blocked or unblocked. An unread set is
        /// replaced by the next one, so a reader always sees the latest state.
        fn blocked(&mut self) -> BlockedSubscription<Self::PublicKey>;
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
pub fn block_peer<B: Blocker>(blocker: &mut B, peer: B::PublicKey) -> Feedback {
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
