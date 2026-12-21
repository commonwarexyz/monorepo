//! Rate-limited [`UnlimitedSender`] wrapper.

use crate::{Recipients, UnlimitedSender};
use commonware_actor::{Feedback, Unreliable};
use commonware_runtime::{Clock, IoBufs, KeyedRateLimiter, Quota};
use commonware_utils::{Array, channel::ring, sync::Mutex};
use std::{cmp, fmt, sync::Arc, time::SystemTime};

/// Provides peer snapshots for [`Recipients::All`] and [`Recipients::AllBut`].
pub trait Connected: Clone + Send + Sync + 'static {
    type Name: Array;

    /// Return the current peer snapshot.
    fn peers(&self) -> Vec<Self::Name> {
        Vec::new()
    }

    /// Subscribe to peer updates.
    ///
    /// The receiver yields the current set of known peers whenever it changes.
    /// New subscriptions should publish the current set promptly so callers do
    /// not have to wait for the next membership change.
    fn subscribe(&self) -> ring::Receiver<Vec<Self::Name>>;
}

/// A wrapper around a [`UnlimitedSender`] that provides rate limiting with retry-time feedback.
pub struct LimitedSender<E, S, P>
where
    E: Clock,
    S: UnlimitedSender,
{
    sender: S,
    state: Arc<Mutex<State<S::Name, E>>>,
    peers: P,
}

struct State<N: Array, E: Clock> {
    // Per-peer rate limiter shared by all clones
    rate_limit: KeyedRateLimiter<N, E>,
    // Latest peer updates for broadcasts
    peer_subscription: ring::Receiver<Vec<N>>,
    // Snapshot used until the subscription yields a newer peer list
    known_peers: Vec<N>,
}

impl<E, S, P> Clone for LimitedSender<E, S, P>
where
    E: Clock,
    S: UnlimitedSender,
    P: Clone,
{
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            state: self.state.clone(),
            peers: self.peers.clone(),
        }
    }
}

impl<E, S, P> fmt::Debug for LimitedSender<E, S, P>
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

impl<E, S, P> LimitedSender<E, S, P>
where
    E: Clock,
    S: UnlimitedSender,
{
    /// Create a new [`LimitedSender`] with the given sender, [`Quota`], and peer source.
    pub fn new(sender: S, quota: Quota, clock: E, peers: P) -> Self
    where
        P: Connected<Name = S::Name>,
    {
        let subscription = peers.subscribe();
        let known_peers = peers.peers();
        Self::with_subscription(sender, quota, clock, peers, known_peers, subscription)
    }

    /// A network that owns the subscription can install it as it registers the sender.
    pub(crate) fn with_subscription(
        sender: S,
        quota: Quota,
        clock: E,
        peers: P,
        known_peers: Vec<S::Name>,
        peer_subscription: ring::Receiver<Vec<S::Name>>,
    ) -> Self {
        let state = Arc::new(Mutex::new(State {
            rate_limit: KeyedRateLimiter::new(quota, clock),
            peer_subscription,
            known_peers,
        }));
        Self {
            sender,
            state,
            peers,
        }
    }

    /// Check that a given set of [`Recipients`] are within the rate limit.
    ///
    /// Returns a [`CheckedSender`] with only the recipients that are not
    /// currently rate-limited. If _all_ recipients are rate-limited, returns
    /// the earliest instant at which all recipients will be available.
    pub fn check(
        &mut self,
        recipients: Recipients<S::Name>,
    ) -> Result<CheckedSender<'_, S>, SystemTime> {
        // All broadcasts use the same snapshot across sender clones.
        let mut state = self.state.lock();
        let State {
            known_peers,
            peer_subscription,
            rate_limit,
        } = &mut *state;
        if matches!(recipients, Recipients::All | Recipients::AllBut(_))
            && let Ok(peers) = peer_subscription.try_recv()
        {
            *known_peers = peers;
            rate_limit.retain_recent();
        }

        // Checking a key spends quota, so exclude peers before checking.
        let recipients = match recipients {
            Recipients::One(peer) => {
                rate_limit.check_key(&peer)?;
                Recipients::One(peer)
            }
            Recipients::Some(peers) => filter_rate_limited(peers.iter(), rate_limit)?,
            Recipients::All => filter_rate_limited(known_peers.iter(), rate_limit)?,
            Recipients::AllBut(excluded) => filter_rate_limited(
                known_peers.iter().filter(|peer| **peer != excluded),
                rate_limit,
            )?,
        };
        drop(state);

        Ok(CheckedSender {
            recipients,
            sender: &mut self.sender,
        })
    }
}

/// An empty set succeeds. A nonempty set with no available peer returns its latest retry time.
fn filter_rate_limited<'a, K, C>(
    peers: impl Iterator<Item = &'a K>,
    rate_limit: &mut KeyedRateLimiter<K, C>,
) -> Result<Recipients<K>, SystemTime>
where
    K: Array,
    C: Clock,
{
    let mut allowed = Vec::new();
    let mut max_retry = None;
    for peer in peers {
        match rate_limit.check_key(peer) {
            Ok(()) => allowed.push(peer.clone()),
            Err(retry) => max_retry = cmp::max(max_retry, Some(retry)),
        }
    }
    if allowed.is_empty()
        && let Some(retry) = max_retry
    {
        return Err(retry);
    }
    Ok(Recipients::Some(allowed))
}

/// An exclusive reference to an [`UnlimitedSender`] with a pre-checked list of
/// recipients that are not currently rate-limited.
///
/// A [`CheckedSender`] can only be acquired via [`LimitedSender::check`].
#[derive(Debug)]
pub struct CheckedSender<'a, S: UnlimitedSender> {
    sender: &'a mut S,
    recipients: Recipients<S::Name>,
}

impl<S: UnlimitedSender> CheckedSender<'_, S> {
    /// A split sender can narrow the checked list after inspecting the payload.
    /// Keep the original order and never add a recipient or spend quota again.
    #[commonware_macros::stability(ALPHA)]
    pub(crate) fn restrict(mut self, selected: &Recipients<S::Name>) -> Option<Self> {
        match &mut self.recipients {
            Recipients::One(peer) => selected.contains(peer).then_some(self),
            Recipients::Some(peers) => {
                peers.retain(|peer| selected.contains(peer));
                (!peers.is_empty()).then_some(self)
            }
            Recipients::All | Recipients::AllBut(_) => unreachable!("broadcast already resolved"),
        }
    }
}

impl<'a, S: UnlimitedSender> crate::CheckedSender for CheckedSender<'a, S> {
    type Name = S::Name;

    fn recipients(&self) -> Vec<Self::Name> {
        match &self.recipients {
            Recipients::All | Recipients::AllBut(_) => unreachable!("broadcast already resolved"),
            Recipients::Some(peers) => peers.clone(),
            Recipients::One(peer) => vec![peer.clone()],
        }
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        self.sender.send(self.recipients, message, priority)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CheckedSender as _;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{IoBuf, Quota, Runner as _, deterministic::Runner};
    use commonware_utils::{NZU32, NZUsize, channel::ring};
    use futures::SinkExt;

    type PublicKey = ed25519::PublicKey;
    type SentMessage = (Recipients<PublicKey>, IoBuf, bool);

    #[derive(Debug, Clone)]
    struct MockSender {
        sent: Arc<Mutex<Vec<SentMessage>>>,
    }

    impl MockSender {
        fn new() -> Self {
            Self {
                sent: Arc::new(Mutex::new(Vec::new())),
            }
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
        type Name = PublicKey;

        fn send(
            &mut self,
            recipients: Recipients<Self::Name>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Unreliable<Feedback> {
            let message = message.into().coalesce();
            self.sent.lock().push((recipients, message, priority));
            Unreliable::new(Feedback::Ok)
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
        type Name = PublicKey;

        fn peers(&self) -> Vec<Self::Name> {
            self.peers.clone()
        }

        fn subscribe(&self) -> ring::Receiver<Vec<Self::Name>> {
            let (_sender, receiver) = ring::channel(NZUsize!(16));
            receiver
        }
    }

    impl Connected for UpdatingPeers {
        type Name = PublicKey;

        fn peers(&self) -> Vec<Self::Name> {
            self.peers.clone()
        }

        fn subscribe(&self) -> ring::Receiver<Vec<Self::Name>> {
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

    /// Only the peers selected by a broadcast spend quota.
    #[test]
    fn check_all_but_preserves_excluded_quota() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::with_peers(vec![key(1), key(2), key(3)]);
            let mut limited = LimitedSender::new(sender, quota_per_second(1), context, peers);

            // The checked recipients and the underlying send must agree.
            let checked = limited.check(Recipients::AllBut(key(2))).unwrap();
            assert_eq!(checked.recipients(), vec![key(1), key(3)]);
            assert!(checked.send(IoBuf::from(b"shard"), true).accepted());
            assert_sent_to(&limited.sender, 0, &[key(1), key(3)]);

            // The excluded peer cannot mask the retry for the other two peers.
            assert!(limited.check(Recipients::AllBut(key(2))).is_err());
            let direct = limited.check(Recipients::One(key(2))).unwrap();
            assert!(direct.send(IoBuf::from(b"direct"), true).accepted());
            assert!(limited.check(Recipients::All).is_err());
        });
    }

    /// Excluding the only peer leaves the shared snapshot and its quota intact.
    #[test]
    fn check_all_but_uses_latest_snapshot() {
        Runner::default().start(|context| async move {
            let (mut updates, receiver) = ring::channel(NZUsize!(1));
            let peers = UpdatingPeers {
                peers: vec![key(1)],
                receiver: Arc::new(Mutex::new(Some(receiver))),
            };
            let mut limited =
                LimitedSender::new(MockSender::new(), quota_per_second(1), context, peers);
            let mut other = limited.clone();

            // Both clones must see the replacement peer.
            updates.send(vec![key(2)]).await.unwrap();
            let empty = limited.check(Recipients::AllBut(key(2))).unwrap();
            assert!(empty.recipients().is_empty());
            let checked = other.check(Recipients::AllBut(key(1))).unwrap();
            assert_eq!(checked.recipients(), vec![key(2)]);
        });
    }

    #[test]
    fn check_one_not_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited = LimitedSender::new(sender, quota_per_second(10), context, peers);

            let checked = limited.check(Recipients::One(key(1))).unwrap();
            assert_eq!(
                checked.send(IoBuf::from(b"hello"), false),
                Unreliable::new(Feedback::Ok)
            );
        });
    }

    #[test]
    fn check_one_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited = LimitedSender::new(sender, quota_per_second(1), context, peers);

            let peer = key(1);

            // First check should succeed and consume the quota
            let checked = limited.check(Recipients::One(peer.clone())).unwrap();
            checked.send(IoBuf::from(b"first"), false);

            // Second check should fail (rate limited)
            let result = limited.check(Recipients::One(peer));
            assert!(result.is_err());
        });
    }

    #[test]
    fn check_some_all_not_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(1), context, peers);

            let peers_list = vec![key(1), key(2), key(3)];
            let checked = limited.check(Recipients::Some(peers_list)).unwrap();
            assert_eq!(
                checked.send(IoBuf::from(b"hello"), false),
                Unreliable::new(Feedback::Ok)
            );
            assert_sent_to(&sender, 0, &[key(1), key(2), key(3)]);
        });
    }

    #[test]
    fn check_some_filters_rate_limited_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(1), context, peers);

            let peer1 = key(1);
            let peer2 = key(2);
            let peer3 = key(3);

            // Rate limit peer1 by sending to it first
            let checked = limited.check(Recipients::One(peer1.clone())).unwrap();
            checked.send(IoBuf::from(b"limit"), false);

            // Check all three peers and expect peer1 to be filtered out
            let expected = vec![peer2.clone(), peer3.clone()];
            let checked = limited
                .check(Recipients::Some(vec![peer1, peer2, peer3]))
                .unwrap();
            checked.send(IoBuf::from(b"filtered"), false);
            assert_sent_to(&sender, 1, &expected);
        });
    }

    #[test]
    fn check_some_all_rate_limited_returns_error() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited = LimitedSender::new(sender, quota_per_second(1), context, peers);

            let peer1 = key(1);
            let peer2 = key(2);

            // Rate limit both peers
            limited
                .check(Recipients::One(peer1.clone()))
                .unwrap()
                .send(IoBuf::from(b"limit1"), false);

            limited
                .check(Recipients::One(peer2.clone()))
                .unwrap()
                .send(IoBuf::from(b"limit2"), false);

            // With both peers rate limited, check should return an error with a retry time
            assert!(limited.check(Recipients::Some(vec![peer1, peer2])).is_err());
        });
    }

    #[test]
    fn check_some_empty_returns_as_is() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited = LimitedSender::new(sender, quota_per_second(10), context, peers);

            // Empty recipients should pass through
            limited.check(Recipients::Some(Vec::new())).unwrap();
        });
    }

    #[test]
    fn check_all_uses_known_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(10), context, peers);

            // No known peers yet
            let checked = limited.check(Recipients::All).unwrap();
            assert!(crate::CheckedSender::recipients(&checked).is_empty());
            checked.send(IoBuf::from(b"empty"), false);

            // Verify that the sender received the message with empty Recipients::Some.
            assert_sent_to(&sender, 0, &[]);
        });
    }

    #[test]
    fn check_all_filters_rate_limited_known_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peer1 = key(1);
            let peer2 = key(2);
            let peers = MockPeers::with_peers(vec![peer1.clone(), peer2.clone()]);
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(1), context, peers);

            // Rate limit peer1
            limited
                .check(Recipients::One(peer1))
                .unwrap()
                .send(IoBuf::from(b"limit"), false);

            // Check All should filter out peer1
            let checked = limited.check(Recipients::All).unwrap();
            checked.send(IoBuf::from(b"filtered"), false);
            assert_sent_to(&sender, 1, &[peer2]);
        });
    }

    #[test]
    fn check_all_returns_error_when_all_known_peers_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peer1 = key(1);
            let peer2 = key(2);
            let peers = MockPeers::with_peers(vec![peer1.clone(), peer2.clone()]);
            let mut limited = LimitedSender::new(sender, quota_per_second(1), context, peers);

            // Rate limit both peers
            limited
                .check(Recipients::One(peer1))
                .unwrap()
                .send(IoBuf::from(b"limit1"), false);

            limited
                .check(Recipients::One(peer2))
                .unwrap()
                .send(IoBuf::from(b"limit2"), false);

            // Check All should fail since all known peers are rate limited
            assert!(limited.check(Recipients::All).is_err());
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

            let checked = limited2.check(Recipients::All).unwrap();
            assert_eq!(crate::CheckedSender::recipients(&checked), vec![updated]);

            let checked = limited1.check(Recipients::All).unwrap();
            assert_eq!(crate::CheckedSender::recipients(&checked), vec![key(2)]);
        });
    }

    #[test]
    fn checked_sender_sends_with_priority() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = MockPeers::new();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(10), context, peers);

            let peer = key(1);
            limited
                .check(Recipients::One(peer))
                .unwrap()
                .send(IoBuf::from(b"priority"), true);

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
                .check(Recipients::One(peer.clone()))
                .unwrap()
                .send(IoBuf::from(b"limit"), false);

            // Second instance should see the rate limit
            assert!(limited2.check(Recipients::One(peer)).is_err());
        });
    }
}
