//! Rate-limited [`UnlimitedSender`] wrapper.

use crate::{Recipients, SendError, UnlimitedSender};
use commonware_actor::{Feedback, Unreliable};
use commonware_cryptography::PublicKey;
use commonware_runtime::{Clock, IoBufs, KeyedRateLimiter, Quota};
use commonware_utils::{channel::ring, sync::Mutex};
use std::{cmp, collections::HashSet, fmt, sync::Arc, time::SystemTime};

/// Provides peer snapshots for resolving [`Recipients::All`].
pub trait Connected: Clone + Send + Sync + 'static {
    type PublicKey: PublicKey;

    /// Return the current peer snapshot.
    fn peers(&self) -> Vec<Self::PublicKey> {
        Vec::new()
    }

    /// Subscribe to peer updates.
    ///
    /// The receiver yields the current set of known peers whenever it changes.
    /// New subscriptions should publish the current set promptly so callers do
    /// not have to wait for the next membership change. The receiver must keep
    /// yielding updates after this source is dropped.
    fn subscribe(&self) -> ring::Receiver<Vec<Self::PublicKey>>;
}

/// A wrapper around a [`UnlimitedSender`] that provides rate limiting with retry-time feedback.
///
/// # Accounting
///
/// [`LimitedSender::try_send`] charges quota only when the wrapped sender accepts the submission,
/// so an unaccepted submission costs nothing. An accepted submission includes each recipient at
/// most once, even if the caller lists it more than once, and costs one cell per included
/// recipient. A recipient can be included while offline. The result lists the charged recipients.
///
/// # Clones
///
/// Clones share one rate limiter. A send holds the lock that all clones share from the rate-limit
/// test, through the submission, to the charge, so no clone can spend a recipient's quota in
/// between.
///
/// While the lock is held, the wrapped sender runs and can drop the submitted payload or one from
/// an earlier submission. The wrapped sender's send method and a payload destructor must not call
/// into any [`LimitedSender`] or [`crate::Sender`], directly or indirectly, and must not wait for
/// a send to finish. A send through a clone waits for the held lock, and sends through two senders
/// can wait for each other's locks. The wrapped sender's send method must return without blocking.
pub struct LimitedSender<E, S>
where
    E: Clock,
    S: UnlimitedSender,
{
    sender: S,
    state: Arc<Mutex<State<S::PublicKey, E>>>,
}

// Smallest number of tracked peers at which an accepted send prunes the rate limiter
const MIN_PRUNE_AT: usize = 64;

struct State<P: PublicKey, E: Clock> {
    // Per-peer rate limiter shared by all clones
    rate_limit: KeyedRateLimiter<P, E>,
    // Latest peer updates from the source used for Recipients::All
    peer_subscription: ring::Receiver<Vec<P>>,
    // Snapshot used until the subscription yields a newer peer list
    known_peers: Vec<P>,
    // Number of tracked peers at which an accepted send next prunes the rate limiter
    prune_at: usize,
}

impl<P: PublicKey, E: Clock> State<P, E> {
    /// Refreshes the peers used for [`Recipients::All`] from the subscription.
    fn refresh_known_peers(&mut self) {
        if let Ok(peers) = self.peer_subscription.try_recv() {
            self.known_peers = unique(peers);
            self.prune();
        }
    }

    /// Returns the unique `recipients` that are not currently rate-limited, without charging
    /// them.
    ///
    /// If _all_ recipients are rate-limited, returns the earliest instant at which all recipients
    /// will be available.
    fn available(&mut self, recipients: Recipients<P>) -> Result<Recipients<P>, SystemTime> {
        let (allowed, max_retry) = match recipients {
            Recipients::One(peer) => {
                self.rate_limit.peek_key(&peer)?;
                return Ok(Recipients::One(peer));
            }
            Recipients::Some(peers) => {
                filter_rate_limited(unique(peers).iter(), &mut self.rate_limit)
            }
            Recipients::All => {
                self.refresh_known_peers();
                filter_rate_limited(self.known_peers.iter(), &mut self.rate_limit)
            }
        };
        match max_retry {
            Some(retry) if allowed.is_empty() => Err(retry),
            _ => Ok(Recipients::Some(allowed)),
        }
    }

    /// Charges each of `peers` for one message.
    fn charge(&mut self, peers: &[P]) {
        for peer in peers {
            // The caller has held the lock since it found the peer available, so its quota remains
            let charged = self.rate_limit.check_key(peer);
            debug_assert!(charged.is_ok(), "available recipient must have quota");
        }
    }

    /// Prunes the rate limiter when it tracks at least `prune_at` peers.
    ///
    /// A pass sets `prune_at` to twice the number of peers it keeps, and to [`MIN_PRUNE_AT`] at
    /// least.
    fn maybe_prune(&mut self) {
        if self.rate_limit.len() >= self.prune_at {
            self.prune();
        }
    }

    /// Forgets peers whose quota has fully replenished.
    fn prune(&mut self) {
        self.rate_limit.retain_recent();
        self.prune_at = cmp::max(MIN_PRUNE_AT, self.rate_limit.len().saturating_mul(2));
    }
}

impl<E, S> Clone for LimitedSender<E, S>
where
    E: Clock,
    S: UnlimitedSender,
{
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            state: self.state.clone(),
        }
    }
}

impl<E, S> fmt::Debug for LimitedSender<E, S>
where
    E: Clock,
    S: UnlimitedSender,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let known_peers = self.state.lock().known_peers.len();
        f.debug_struct("LimitedSender")
            .field("known_peers", &known_peers)
            .finish_non_exhaustive()
    }
}

impl<E, S> LimitedSender<E, S>
where
    E: Clock,
    S: UnlimitedSender,
{
    /// Create a new [`LimitedSender`] with the given sender, [`Quota`], and peer source.
    ///
    /// It takes the first snapshot and the subscription from `peers` and does not keep `peers`.
    pub fn new(
        sender: S,
        quota: Quota,
        clock: E,
        peers: impl Connected<PublicKey = S::PublicKey>,
    ) -> Self {
        let state = Arc::new(Mutex::new(State {
            rate_limit: KeyedRateLimiter::new(quota, clock),
            peer_subscription: peers.subscribe(),
            known_peers: unique(peers.peers()),
            prune_at: MIN_PRUNE_AT,
        }));
        Self { sender, state }
    }

    /// Sends a message to the unique `recipients` that are not rate-limited, and charges each of
    /// them one message if the submission is accepted.
    ///
    /// Returns the charged recipients, or an empty list if the submission had no recipients.
    /// Returns [`SendError::Limited`] if the submission has at least one recipient and every
    /// recipient is rate-limited, with the latest retry time among those recipients. If the
    /// wrapped sender does not accept the submission, returns [`SendError::Rejected`] or
    /// [`SendError::Closed`].
    pub fn try_send(
        &mut self,
        recipients: Recipients<S::PublicKey>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Result<Vec<S::PublicKey>, SendError> {
        // Convert the message before taking the lock shared by all clones, as the conversion may
        // run arbitrary code
        let message = message.into();

        // Hold the lock from the availability test to the charge, so no clone can spend the quota
        // of a recipient in between
        let mut state = self.state.lock();
        let recipients = state.available(recipients).map_err(SendError::Limited)?;
        let peers = resolved(&recipients);
        match self.sender.send(recipients, message, priority) {
            Unreliable::Outcome(Feedback::Ok | Feedback::Backoff) => {
                state.charge(&peers);
                state.maybe_prune();
                Ok(peers)
            }
            Unreliable::Outcome(Feedback::Closed) => Err(SendError::Closed),
            Unreliable::Rejected => Err(SendError::Rejected),
        }
    }

    /// Returns the unique `recipients` that are not rate-limited, without charging them.
    #[cfg(test)]
    pub(crate) fn available(
        &mut self,
        recipients: Recipients<S::PublicKey>,
    ) -> Result<Vec<S::PublicKey>, SystemTime> {
        self.state
            .lock()
            .available(recipients)
            .map(|recipients| resolved(&recipients))
    }
}

/// Returns the peers of `recipients` resolved by [`State::available`].
fn resolved<P: PublicKey>(recipients: &Recipients<P>) -> Vec<P> {
    match recipients {
        Recipients::One(peer) => vec![peer.clone()],
        Recipients::Some(peers) => peers.clone(),
        Recipients::All => unreachable!("available recipients are always resolved"),
    }
}

/// Returns `peers` without repeats, keeping the first occurrence of each peer.
pub(crate) fn unique<P: PublicKey>(mut peers: Vec<P>) -> Vec<P> {
    if peers.len() > 1 {
        let mut seen = HashSet::with_capacity(peers.len());
        peers.retain(|peer| seen.insert(peer.clone()));
    }
    peers
}

/// Filters unique peers by rate limit without charging them, returning the peers that pass and
/// the latest retry time among those that don't.
fn filter_rate_limited<'a, K, C>(
    peers: impl Iterator<Item = &'a K>,
    rate_limit: &mut KeyedRateLimiter<K, C>,
) -> (Vec<K>, Option<SystemTime>)
where
    K: PublicKey,
    C: Clock,
{
    let mut allowed = Vec::new();
    let mut max_retry: Option<SystemTime> = None;
    for peer in peers {
        match rate_limit.peek_key(peer) {
            Ok(()) => allowed.push(peer.clone()),
            Err(retry) => {
                max_retry = Some(max_retry.map_or(retry, |current| cmp::max(current, retry)));
            }
        }
    }
    (allowed, max_retry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{IoBuf, Quota, Runner as _, Supervisor as _, deterministic::Runner};
    use commonware_utils::{NZU32, NZUsize, channel::ring};
    use futures::SinkExt;
    use std::time::Duration;

    type PublicKey = ed25519::PublicKey;
    type SentMessage = (Recipients<PublicKey>, IoBuf, bool);

    #[derive(Debug, Clone)]
    struct MockSender {
        sent: Arc<Mutex<Vec<SentMessage>>>,
        feedback: Arc<Mutex<Unreliable<Feedback>>>,
    }

    impl MockSender {
        fn new() -> Self {
            Self {
                sent: Arc::new(Mutex::new(Vec::new())),
                feedback: Arc::new(Mutex::new(Unreliable::new(Feedback::Ok))),
            }
        }

        fn set_feedback(&self, feedback: Unreliable<Feedback>) {
            *self.feedback.lock() = feedback;
        }

        fn sent_messages(&self) -> Vec<SentMessage> {
            self.sent.lock().clone()
        }
    }

    fn assert_sent_to(sender: &MockSender, index: usize, expected: &[PublicKey]) {
        let messages = sender.sent_messages();
        let Recipients::Some(sent) = &messages[index].0 else {
            panic!("expected Recipients::Some");
        };
        assert_eq!(sent, expected);
    }

    impl UnlimitedSender for MockSender {
        type PublicKey = PublicKey;

        fn send(
            &mut self,
            recipients: Recipients<Self::PublicKey>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Unreliable<Feedback> {
            let message = message.into().coalesce();
            let feedback = *self.feedback.lock();
            if feedback.accepted() {
                self.sent.lock().push((recipients, message, priority));
            }
            feedback
        }
    }

    #[derive(Clone)]
    struct MockPeers {
        peers: Vec<PublicKey>,
    }

    #[derive(Clone)]
    struct UpdatingPeers {
        peers: Vec<PublicKey>,
        receiver: Arc<Mutex<Option<ring::Receiver<Vec<PublicKey>>>>>,
    }

    impl MockPeers {
        fn new() -> Self {
            Self { peers: Vec::new() }
        }

        fn with_peers(peers: Vec<PublicKey>) -> Self {
            Self { peers }
        }
    }

    impl Connected for MockPeers {
        type PublicKey = PublicKey;

        fn peers(&self) -> Vec<Self::PublicKey> {
            self.peers.clone()
        }

        fn subscribe(&self) -> ring::Receiver<Vec<Self::PublicKey>> {
            let (_sender, receiver) = ring::channel(NZUsize!(16));
            receiver
        }
    }

    impl Connected for UpdatingPeers {
        type PublicKey = PublicKey;

        fn peers(&self) -> Vec<Self::PublicKey> {
            self.peers.clone()
        }

        fn subscribe(&self) -> ring::Receiver<Vec<Self::PublicKey>> {
            self.receiver
                .lock()
                .take()
                .expect("subscription should only be created once")
        }
    }

    fn key(seed: u64) -> PublicKey {
        ed25519::PrivateKey::from_seed(seed).public_key()
    }

    fn quota_per_second(n: u32) -> Quota {
        Quota::per_second(NZU32!(n))
    }

    #[test]
    fn send_one_not_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited = LimitedSender::new(sender, quota_per_second(10), context, peers);

            let peer = key(1);
            assert_eq!(
                limited.try_send(Recipients::One(peer.clone()), IoBuf::from(b"hello"), false),
                Ok(vec![peer])
            );
        });
    }

    #[test]
    fn send_one_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited = LimitedSender::new(sender, quota_per_second(1), context, peers);

            let peer = key(1);

            // The first accepted send spends the peer's only cell
            limited
                .try_send(Recipients::One(peer.clone()), IoBuf::from(b"first"), false)
                .unwrap();

            // Second send should fail (rate limited)
            let result = limited.try_send(Recipients::One(peer), IoBuf::from(b"second"), false);
            assert!(matches!(result, Err(SendError::Limited(_))));
        });
    }

    #[test]
    fn send_some_all_not_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(1), context, peers);

            let peers_list = vec![key(1), key(2), key(3)];
            assert_eq!(
                limited.try_send(
                    Recipients::Some(peers_list.clone()),
                    IoBuf::from(b"hello"),
                    false
                ),
                Ok(peers_list)
            );
            assert_sent_to(&sender, 0, &[key(1), key(2), key(3)]);
        });
    }

    #[test]
    fn send_some_filters_rate_limited_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(1), context, peers);

            let peer1 = key(1);
            let peer2 = key(2);
            let peer3 = key(3);

            // Rate limit peer1 by sending to it first
            limited
                .try_send(Recipients::One(peer1.clone()), IoBuf::from(b"limit"), false)
                .unwrap();

            // Send to all three peers and expect peer1 to be filtered out
            let expected = vec![peer2.clone(), peer3.clone()];
            assert_eq!(
                limited.try_send(
                    Recipients::Some(vec![peer1, peer2, peer3]),
                    IoBuf::from(b"filtered"),
                    false
                ),
                Ok(expected.clone())
            );
            assert_sent_to(&sender, 1, &expected);
        });
    }

    #[test]
    fn send_some_all_rate_limited_returns_error() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender, quota_per_second(1), context.child("limiter"), peers);

            let peer1 = key(1);
            let peer2 = key(2);

            // Rate limit both peers, the second one later
            limited
                .try_send(
                    Recipients::One(peer1.clone()),
                    IoBuf::from(b"limit1"),
                    false,
                )
                .unwrap();
            context.sleep(Duration::from_millis(250)).await;
            limited
                .try_send(
                    Recipients::One(peer2.clone()),
                    IoBuf::from(b"limit2"),
                    false,
                )
                .unwrap();

            // The retry time is when the last peer has quota again, in either order
            let retry = context.current() + Duration::from_secs(1);
            for recipients in [vec![peer1.clone(), peer2.clone()], vec![peer2, peer1]] {
                assert_eq!(
                    limited.try_send(Recipients::Some(recipients), IoBuf::from(b"limited"), false),
                    Err(SendError::Limited(retry))
                );
            }
        });
    }

    #[test]
    fn send_some_empty_returns_as_is() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(10), context, peers);

            // Empty recipients pass through and are submitted as an empty set
            assert_eq!(
                limited.try_send(Recipients::Some(Vec::new()), IoBuf::from(b"empty"), false),
                Ok(Vec::new())
            );
            assert_eq!(sender.sent_messages().len(), 1);
            assert_sent_to(&sender, 0, &[]);
        });
    }

    #[test]
    fn send_all_uses_known_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(10), context, peers);

            // No known peers yet
            assert_eq!(
                limited.try_send(Recipients::All, IoBuf::from(b"empty"), false),
                Ok(Vec::new())
            );

            // Verify that the sender received the message with empty Recipients::Some.
            assert_sent_to(&sender, 0, &[]);
        });
    }

    #[test]
    fn send_all_filters_rate_limited_known_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peer1 = key(1);
            let peer2 = key(2);
            let peers = MockPeers::with_peers(vec![peer1.clone(), peer2.clone()]);
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(1), context, peers);

            // Rate limit peer1
            limited
                .try_send(Recipients::One(peer1), IoBuf::from(b"limit"), false)
                .unwrap();

            // Sending to all should filter out peer1
            limited
                .try_send(Recipients::All, IoBuf::from(b"filtered"), false)
                .unwrap();
            assert_sent_to(&sender, 1, &[peer2]);
        });
    }

    #[test]
    fn send_all_returns_error_when_all_known_peers_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peer1 = key(1);
            let peer2 = key(2);
            let peers = MockPeers::with_peers(vec![peer1.clone(), peer2.clone()]);
            let mut limited = LimitedSender::new(sender, quota_per_second(1), context, peers);

            // Rate limit both peers
            limited
                .try_send(Recipients::One(peer1), IoBuf::from(b"limit1"), false)
                .unwrap();
            limited
                .try_send(Recipients::One(peer2), IoBuf::from(b"limit2"), false)
                .unwrap();

            // Sending to all should fail since all known peers are rate limited
            let result = limited.try_send(Recipients::All, IoBuf::from(b"limited"), false);
            assert!(matches!(result, Err(SendError::Limited(_))));
        });
    }

    #[test]
    fn clone_shares_peer_updates() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let initial = key(1);
            let updated = key(2);
            let (updates, receiver) = ring::channel(NZUsize!(1));
            let peers = UpdatingPeers {
                peers: vec![initial],
                receiver: Arc::new(Mutex::new(Some(receiver))),
            };
            let mut limited1 = LimitedSender::new(sender, quota_per_second(10), context, peers);

            let mut limited2 = limited1.clone();
            let mut updates = updates;
            updates.send(vec![updated.clone()]).await.unwrap();

            assert_eq!(limited2.available(Recipients::All).unwrap(), vec![updated]);
            assert_eq!(limited1.available(Recipients::All).unwrap(), vec![key(2)]);
        });
    }

    #[test]
    fn send_with_priority() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(10), context, peers);

            let peer = key(1);
            limited
                .try_send(Recipients::One(peer), IoBuf::from(b"priority"), true)
                .unwrap();

            let messages = sender.sent_messages();
            assert_eq!(messages.len(), 1);
            assert!(messages[0].2); // priority flag
        });
    }

    #[test]
    fn rate_limit_shared_across_clones() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited1 = LimitedSender::new(sender, quota_per_second(1), context, peers);
            let mut limited2 = limited1.clone();

            let peer = key(1);

            // Rate limit peer via first instance
            limited1
                .try_send(Recipients::One(peer.clone()), IoBuf::from(b"limit"), false)
                .unwrap();

            // Second instance should see the rate limit
            assert!(limited2.available(Recipients::One(peer)).is_err());
        });
    }

    #[test]
    fn unaccepted_send_does_not_charge() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(1), context, peers);
            let peer1 = key(1);
            let peer2 = key(2);
            let both = Recipients::Some(vec![peer1.clone(), peer2.clone()]);

            for (feedback, error) in [
                (Unreliable::Rejected, SendError::Rejected),
                (Unreliable::new(Feedback::Closed), SendError::Closed),
            ] {
                sender.set_feedback(feedback);
                for recipients in [Recipients::One(peer1.clone()), both.clone()] {
                    assert_eq!(
                        limited.try_send(recipients, IoBuf::from(b"dropped"), false),
                        Err(error)
                    );
                }
            }

            // Every peer still has its full quota. A submission accepted with backoff is charged.
            sender.set_feedback(Unreliable::new(Feedback::Backoff));
            assert_eq!(
                limited.try_send(both.clone(), IoBuf::from(b"sent"), false),
                Ok(vec![peer1.clone(), peer2.clone()])
            );
            assert_sent_to(&sender, 0, &[peer1, peer2]);
            assert!(limited.available(both).is_err());
        });
    }

    #[test]
    fn duplicate_recipients_charged_once() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peer1 = key(1);
            let peer2 = key(2);

            // The peer source repeats a peer in its first snapshot and in an update
            let (mut updates, receiver) = ring::channel(NZUsize!(1));
            let peers = UpdatingPeers {
                peers: vec![peer1.clone(), peer2.clone(), peer1.clone()],
                receiver: Arc::new(Mutex::new(Some(receiver))),
            };
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(3), context, peers);

            // A repeated recipient is sent to once
            let recipients = Recipients::Some(vec![peer1.clone(), peer2.clone(), peer1.clone()]);
            assert_eq!(
                limited.try_send(recipients, IoBuf::from(b"first"), false),
                Ok(vec![peer1.clone(), peer2.clone()])
            );
            assert_sent_to(&sender, 0, &[peer1.clone(), peer2.clone()]);

            // A peer that the first snapshot repeats is sent to once
            assert_eq!(
                limited.try_send(Recipients::All, IoBuf::from(b"second"), false),
                Ok(vec![peer1.clone(), peer2.clone()])
            );
            assert_sent_to(&sender, 1, &[peer1.clone(), peer2.clone()]);

            // A peer that an update repeats is sent to once, in first-occurrence order
            updates
                .send(vec![peer2.clone(), peer1.clone(), peer2.clone()])
                .await
                .unwrap();
            assert_eq!(
                limited.try_send(Recipients::All, IoBuf::from(b"third"), false),
                Ok(vec![peer2.clone(), peer1.clone()])
            );
            assert_sent_to(&sender, 2, &[peer2, peer1.clone()]);

            // Each send consumed one of the three messages in the burst
            assert!(limited.available(Recipients::One(peer1)).is_err());
        });
    }

    #[test]
    fn peer_update_prunes_replenished_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let stale = key(1);
            let partial = key(2);
            let (mut updates, receiver) = ring::channel(NZUsize!(1));
            let peers = UpdatingPeers {
                peers: vec![stale.clone(), partial.clone()],
                receiver: Arc::new(Mutex::new(Some(receiver))),
            };
            let mut limited =
                LimitedSender::new(sender, quota_per_second(2), context.child("limiter"), peers);

            // stale fully replenishes while partial still has one message of its burst spent
            limited
                .try_send(Recipients::One(stale.clone()), IoBuf::from(b"hello"), false)
                .unwrap();
            context.sleep(Duration::from_secs(1)).await;
            limited
                .try_send(
                    Recipients::One(partial.clone()),
                    IoBuf::from(b"hello"),
                    false,
                )
                .unwrap();
            assert_eq!(limited.state.lock().rate_limit.len(), 2);

            // Addressing all peers without a membership update does not prune
            limited.available(Recipients::All).unwrap();
            assert_eq!(limited.state.lock().rate_limit.len(), 2);

            // A membership update prunes the replenished peer and retains the partial one
            updates.send(vec![stale, partial.clone()]).await.unwrap();
            limited.available(Recipients::All).unwrap();
            assert_eq!(limited.state.lock().rate_limit.len(), 1);

            // partial retained its spent quota, so one more message exhausts its burst
            limited
                .try_send(
                    Recipients::One(partial.clone()),
                    IoBuf::from(b"hello"),
                    false,
                )
                .unwrap();
            assert!(limited.available(Recipients::One(partial)).is_err());
        });
    }

    #[test]
    fn targeted_sends_prune_replenished_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender, quota_per_second(1), context.child("limiter"), peers);

            // Send to many peers without ever addressing Recipients::All
            let rounds = 8u64;
            let per_round = 128u64;
            for round in 0..rounds {
                for i in 0..per_round {
                    let peer = key(round * per_round + i);
                    limited
                        .try_send(Recipients::One(peer), IoBuf::from(b"hello"), false)
                        .unwrap();
                }
                context.sleep(Duration::from_secs(2)).await;
            }

            // Peers from earlier rounds have fully replenished and are no longer tracked
            let tracked = limited.state.lock().rate_limit.len();
            assert!(tracked <= 2 * per_round as usize, "tracked {tracked} peers");

            // A peer that has not replenished is retained across pruning
            let limited_peer = key(u64::MAX);
            limited
                .try_send(
                    Recipients::One(limited_peer.clone()),
                    IoBuf::from(b"hello"),
                    false,
                )
                .unwrap();
            for i in 0..per_round {
                limited
                    .try_send(
                        Recipients::One(key(rounds * per_round + i)),
                        IoBuf::from(b"hello"),
                        false,
                    )
                    .unwrap();
            }
            assert!(limited.available(Recipients::One(limited_peer)).is_err());
        });
    }
}
