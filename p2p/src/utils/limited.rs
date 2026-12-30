//! Rate-limited [`UnlimitedSender`] wrapper.

use crate::{Recipients, SendError, Sender, UnlimitedSender};
use commonware_actor::{Feedback, Unreliable};
use commonware_runtime::{Clock, IoBufs, KeyedRateLimiter, Quota};
use commonware_utils::{Array, sync::Mutex};
use std::{cmp, collections::HashSet, fmt, mem, sync::Arc, time::SystemTime};

/// The peer list [`LimitedSender`] uses for [`Recipients::All`] and [`Recipients::AllBut`].
///
/// Clones share the list. [`PeerList::set`] replaces it and increments its version even when the
/// entries are identical. On each broadcast, the sender reads the list and version together and
/// prunes its rate limiter if the version has changed since its last read.
///
/// The sender holds its own lock while reading the list. [`PeerList::set`] takes only the list lock
/// and holds it just long enough to replace the list.
#[derive(Clone)]
pub struct PeerList<N: Array>(Arc<Mutex<(u64, Arc<[N]>)>>);

impl<N: Array> Default for PeerList<N> {
    /// Returns an empty list at version zero.
    fn default() -> Self {
        Self(Arc::new(Mutex::new((0, Vec::new().into()))))
    }
}

impl<N: Array> PeerList<N> {
    /// Replaces the list with `peers` without repeats, keeping the first occurrence of each peer.
    pub fn set(&self, peers: Vec<N>) {
        let peers: Arc<[N]> = unique(peers).into();
        let mut snapshot = self.0.lock();
        snapshot.0 += 1;
        let old = mem::replace(&mut snapshot.1, peers);
        drop(snapshot);

        // Drop the old list after the lock is released
        drop(old);
    }

    /// Returns the version and the list.
    fn get(&self) -> (u64, Arc<[N]>) {
        let snapshot = self.0.lock();
        (snapshot.0, snapshot.1.clone())
    }
}

/// A wrapper around a [`UnlimitedSender`] that provides rate limiting with retry-time feedback.
///
/// # Accounting
///
/// When the wrapped sender accepts a message, [`LimitedSender::try_send`] charges one cell
/// per distinct recipient, including offline peers. It returns each charged peer once.
/// Unaccepted sends cost nothing.
///
/// # Clones
///
/// Clones share a rate limiter. A send holds one lock across the quota check, submission and
/// charge so two clones cannot spend the same cell.
///
/// The wrapped sender must return without blocking. It can drop the current payload or an
/// earlier one while `LimitedSender::try_send` holds the lock. Neither the wrapped sender's
/// send method nor a payload destructor may call any [`LimitedSender`] or [`crate::Sender`],
/// directly or indirectly, or wait for a send to finish. A clone would wait for the same lock.
/// Two senders could each wait for the other's lock.
pub struct LimitedSender<E, S>
where
    E: Clock,
    S: UnlimitedSender,
{
    sender: S,
    state: Arc<Mutex<State<S::Name, E>>>,
}

// Minimum number of tracked peers for pruning after an accepted send
const MIN_PRUNE_AT: usize = 64;

struct State<N: Array, E: Clock> {
    // Per-peer rate limiter shared by all clones
    rate_limit: KeyedRateLimiter<N, E>,
    // Peers used for broadcasts
    peers: PeerList<N>,
    // Version of peers at the last read
    peers_version: u64,
    // Prune after an accepted send if the limiter tracks at least this many peers
    prune_at: usize,
}

impl<N: Array, E: Clock> State<N, E> {
    /// Returns each recipient with available quota once, without charging it.
    ///
    /// If the recipient list is nonempty and all peers are over quota, returns the latest
    /// retry time among them.
    fn available(&mut self, recipients: Recipients<N>) -> Result<Recipients<N>, SystemTime> {
        let (allowed, max_retry) = match recipients {
            Recipients::One(peer) => {
                self.rate_limit.peek_key(&peer)?;
                return Ok(Recipients::One(peer));
            }
            Recipients::Some(peers) => {
                filter_rate_limited(unique(peers).iter(), &mut self.rate_limit)
            }
            recipients @ (Recipients::All | Recipients::AllBut(_)) => {
                // After the list shrinks, sends can reuse existing keys indefinitely. The map
                // may never reach prune_at, leaving refilled entries for peers that left.
                let (version, peers) = self.peers.get();
                if version != self.peers_version {
                    self.peers_version = version;
                    self.prune();
                }

                // Only the selected peers should affect the retry time
                filter_rate_limited(
                    peers.iter().filter(|peer| recipients.contains(peer)),
                    &mut self.rate_limit,
                )
            }
        };
        match max_retry {
            Some(retry) if allowed.is_empty() => Err(retry),
            _ => Ok(Recipients::Some(allowed)),
        }
    }

    /// Charges each of `peers` for one message.
    fn charge(&mut self, peers: &[N]) {
        for peer in peers {
            // The caller still holds the lock, so no clone could spend this cell after the check
            let charged = self.rate_limit.check_key(peer);
            debug_assert!(charged.is_ok(), "available recipient must have quota");
        }
    }

    /// Prunes the rate limiter when it tracks at least `prune_at` peers.
    ///
    /// The next threshold is twice the number of peers left after pruning, with a minimum of
    /// [`MIN_PRUNE_AT`].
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
        let peers = self.state.lock().peers.get().1.len();
        f.debug_struct("LimitedSender")
            .field("peers", &peers)
            .finish_non_exhaustive()
    }
}

impl<E, S> LimitedSender<E, S>
where
    E: Clock,
    S: UnlimitedSender,
{
    /// Wraps `sender` with a per-peer [`Quota`] and a shared [`PeerList`] for broadcasts.
    pub fn new(sender: S, quota: Quota, clock: E, peers: PeerList<S::Name>) -> Self {
        let (peers_version, _) = peers.get();
        let state = Arc::new(Mutex::new(State {
            rate_limit: KeyedRateLimiter::new(quota, clock),
            peers,
            peers_version,
            prune_at: MIN_PRUNE_AT,
        }));
        Self { sender, state }
    }

    /// Checks quota before filtering and returns [`SendError::Limited`] when the request has at
    /// least one peer and all are over quota. Returns [`SendError::Rejected`] if `selected` is
    /// `Some` and leaves no peers. Otherwise, the wrapped sender gets only the remaining peers.
    /// An accepted send charges and returns every requested peer with quota.
    pub(crate) fn submit(
        &mut self,
        recipients: Recipients<S::Name>,
        selected: Option<&Recipients<S::Name>>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Result<Vec<S::Name>, SendError> {
        // Convert before locking because the conversion can run arbitrary code
        let message = message.into();

        // Hold the lock across availability check, send, and charge so no clone can spend a
        // recipient's quota in between
        let mut state = self.state.lock();
        let mut recipients = state.available(recipients).map_err(SendError::Limited)?;
        let peers = resolved(&recipients);
        if let Some(selected) = selected {
            // Keep the order of the available peers and never add one
            let kept: Vec<_> = peers
                .iter()
                .filter(|peer| selected.contains(peer))
                .cloned()
                .collect();
            if kept.is_empty() {
                return Err(SendError::Rejected);
            }
            recipients = Recipients::Some(kept);
        }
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
        recipients: Recipients<S::Name>,
    ) -> Result<Vec<S::Name>, SystemTime> {
        self.state
            .lock()
            .available(recipients)
            .map(|recipients| resolved(&recipients))
    }
}

impl<E, S> Sender for LimitedSender<E, S>
where
    E: Clock,
    S: UnlimitedSender,
{
    type Name = S::Name;

    fn try_send(
        &mut self,
        recipients: Recipients<S::Name>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Result<Vec<S::Name>, SendError> {
        self.submit(recipients, None, message, priority)
    }
}

/// Returns the peers of `recipients` resolved by [`State::available`].
fn resolved<N: Array>(recipients: &Recipients<N>) -> Vec<N> {
    match recipients {
        Recipients::One(peer) => vec![peer.clone()],
        Recipients::Some(peers) => peers.clone(),
        Recipients::All | Recipients::AllBut(_) => {
            unreachable!("available recipients are always resolved")
        }
    }
}

/// Returns `peers` without repeats, keeping the first occurrence of each peer.
pub(crate) fn unique<N: Array>(mut peers: Vec<N>) -> Vec<N> {
    if peers.len() > 1 {
        let mut seen = HashSet::with_capacity(peers.len());
        peers.retain(|peer| seen.insert(peer.clone()));
    }
    peers
}

/// Checks distinct peers without charging them. Returns the peers with quota and the latest
/// retry time among the rest, if any.
fn filter_rate_limited<'a, K, C>(
    peers: impl Iterator<Item = &'a K>,
    rate_limit: &mut KeyedRateLimiter<K, C>,
) -> (Vec<K>, Option<SystemTime>)
where
    K: Array,
    C: Clock,
{
    let mut allowed = Vec::new();
    let mut max_retry = None;
    for peer in peers {
        match rate_limit.peek_key(peer) {
            Ok(()) => allowed.push(peer.clone()),
            Err(retry) => max_retry = cmp::max(max_retry, Some(retry)),
        }
    }
    (allowed, max_retry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{
        IoBuf, Quota, Runner as _, Supervisor as _,
        deterministic::{self, Runner},
    };
    use commonware_utils::NZU32;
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
        type Name = PublicKey;

        fn send(
            &mut self,
            recipients: Recipients<Self::Name>,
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

    fn with_peers(list: Vec<PublicKey>) -> PeerList<PublicKey> {
        let peers = PeerList::default();
        peers.set(list);
        peers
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
            let peers = PeerList::default();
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
            let peers = PeerList::default();
            let mut limited = LimitedSender::new(sender, quota_per_second(1), context, peers);

            let peer = key(1);

            // The first accepted send spends the peer's only cell
            limited
                .try_send(Recipients::One(peer.clone()), IoBuf::from(b"first"), false)
                .unwrap();

            // The second send exceeds the peer's quota
            let result = limited.try_send(Recipients::One(peer), IoBuf::from(b"second"), false);
            assert!(matches!(result, Err(SendError::Limited(_))));
        });
    }

    #[test]
    fn send_some_all_not_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = PeerList::default();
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
            let peers = PeerList::default();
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
            let peers = PeerList::default();
            let mut limited =
                LimitedSender::new(sender, quota_per_second(1), context.child("limiter"), peers);

            let peer1 = key(1);
            let peer2 = key(2);

            // Exhaust the peers' quotas at different times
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

            // The retry time must be the later refill, regardless of recipient order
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
            let peers = PeerList::default();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(10), context, peers);

            // The sender still submits a message with an empty recipient list
            assert_eq!(
                limited.try_send(Recipients::Some(Vec::new()), IoBuf::from(b"empty"), false),
                Ok(Vec::new())
            );
            assert_eq!(sender.sent_messages().len(), 1);
            assert_sent_to(&sender, 0, &[]);
        });
    }

    #[test]
    fn send_all_with_empty_peer_list_submits_no_recipients() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = PeerList::default();
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(10), context, peers);

            assert_eq!(
                limited.try_send(Recipients::All, IoBuf::from(b"empty"), false),
                Ok(Vec::new())
            );

            // Verify that the sender received the message with empty Recipients::Some.
            assert_sent_to(&sender, 0, &[]);
        });
    }

    #[test]
    fn send_all_filters_rate_limited_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peer1 = key(1);
            let peer2 = key(2);
            let peers = with_peers(vec![peer1.clone(), peer2.clone()]);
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
    fn send_all_returns_error_when_all_peers_rate_limited() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peer1 = key(1);
            let peer2 = key(2);
            let peers = with_peers(vec![peer1.clone(), peer2.clone()]);
            let mut limited = LimitedSender::new(sender, quota_per_second(1), context, peers);

            // Rate limit both peers
            limited
                .try_send(Recipients::One(peer1), IoBuf::from(b"limit1"), false)
                .unwrap();
            limited
                .try_send(Recipients::One(peer2), IoBuf::from(b"limit2"), false)
                .unwrap();

            // Sending to all should fail since all peers are rate limited
            let result = limited.try_send(Recipients::All, IoBuf::from(b"limited"), false);
            assert!(matches!(result, Err(SendError::Limited(_))));
        });
    }

    /// Only the peers selected by a broadcast spend quota.
    #[test]
    fn send_all_but_preserves_excluded_quota() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = with_peers(vec![key(1), key(2), key(3)]);
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(1), context, peers);

            // The returned recipients and the underlying send must agree.
            assert_eq!(
                limited.try_send(Recipients::AllBut(key(2)), IoBuf::from(b"shard"), true),
                Ok(vec![key(1), key(3)])
            );
            assert_sent_to(&sender, 0, &[key(1), key(3)]);

            // The excluded peer cannot mask the retry for the other two peers.
            let result = limited.try_send(Recipients::AllBut(key(2)), IoBuf::from(b"shard"), true);
            assert!(matches!(result, Err(SendError::Limited(_))));
            assert_eq!(
                limited.try_send(Recipients::One(key(2)), IoBuf::from(b"direct"), true),
                Ok(vec![key(2)])
            );
            let result = limited.try_send(Recipients::All, IoBuf::from(b"all"), true);
            assert!(matches!(result, Err(SendError::Limited(_))));
        });
    }

    /// Both clones use the updated list and skip the excluded peer, even when it is over quota.
    #[test]
    fn send_all_but_uses_latest_list() {
        Runner::default().start(|context| async move {
            let peers = with_peers(vec![key(1)]);
            let mut limited = LimitedSender::new(
                MockSender::new(),
                quota_per_second(1),
                context,
                peers.clone(),
            );
            let mut other = limited.clone();

            // Both clones must see the replacement peer.
            peers.set(vec![key(2)]);
            assert_eq!(
                limited.try_send(Recipients::AllBut(key(2)), IoBuf::from(b"none"), true),
                Ok(Vec::new())
            );
            assert_eq!(
                other.try_send(Recipients::AllBut(key(1)), IoBuf::from(b"shard"), true),
                Ok(vec![key(2)])
            );

            // The only peer is now over quota. Excluding it must still succeed.
            assert_eq!(
                limited.try_send(Recipients::AllBut(key(2)), IoBuf::from(b"none"), true),
                Ok(Vec::new())
            );
        });
    }

    #[test]
    fn clone_shares_peer_updates() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let initial = key(1);
            let updated = key(2);
            let peers = with_peers(vec![initial]);
            let mut limited1 =
                LimitedSender::new(sender, quota_per_second(10), context, peers.clone());
            let mut limited2 = limited1.clone();
            peers.set(vec![updated.clone()]);

            // The senders read the last list after every other handle to it is dropped
            drop(peers);
            assert_eq!(limited2.available(Recipients::All).unwrap(), vec![updated]);
            assert_eq!(limited1.available(Recipients::All).unwrap(), vec![key(2)]);
        });
    }

    #[test]
    fn send_with_priority() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = PeerList::default();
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
            let peers = PeerList::default();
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
    fn wrapped_send_runs_under_shared_lock() {
        type Shared = Arc<Mutex<State<PublicKey, deterministic::Context>>>;

        #[derive(Clone)]
        struct Probe(Option<Shared>);

        impl UnlimitedSender for Probe {
            type Name = PublicKey;

            fn send(
                &mut self,
                _: Recipients<Self::Name>,
                message: impl Into<IoBufs> + Send,
                _: bool,
            ) -> Unreliable<Feedback> {
                assert!(self.0.as_ref().unwrap().try_lock().is_none());
                let _: IoBufs = message.into();
                Unreliable::new(Feedback::Ok)
            }
        }

        /// A message whose conversion checks that the sender does not hold the lock.
        struct Unlocked(Shared);

        impl From<Unlocked> for IoBufs {
            fn from(unlocked: Unlocked) -> Self {
                assert!(unlocked.0.try_lock().is_some());
                IoBuf::from(b"hello").into()
            }
        }

        Runner::default().start(|context| async move {
            let peers = PeerList::default();
            let mut limited = LimitedSender::new(Probe(None), quota_per_second(1), context, peers);
            limited.sender.0 = Some(limited.state.clone());

            let message = Unlocked(limited.state.clone());
            assert_eq!(
                limited.try_send(Recipients::One(key(1)), message, false),
                Ok(vec![key(1)])
            );
        });
    }

    #[test]
    fn unaccepted_send_does_not_charge() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = PeerList::default();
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

            // Include duplicate peers in both the initial list and a later update
            let peers = with_peers(vec![peer1.clone(), peer2.clone(), peer1.clone()]);
            let mut limited =
                LimitedSender::new(sender.clone(), quota_per_second(3), context, peers.clone());

            // A repeated recipient is sent to once
            let recipients = Recipients::Some(vec![peer1.clone(), peer2.clone(), peer1.clone()]);
            assert_eq!(
                limited.try_send(recipients, IoBuf::from(b"first"), false),
                Ok(vec![peer1.clone(), peer2.clone()])
            );
            assert_sent_to(&sender, 0, &[peer1.clone(), peer2.clone()]);

            // Duplicate peers in the initial list are sent to once
            assert_eq!(
                limited.try_send(Recipients::All, IoBuf::from(b"second"), false),
                Ok(vec![peer1.clone(), peer2.clone()])
            );
            assert_sent_to(&sender, 1, &[peer1.clone(), peer2.clone()]);

            // Duplicate peers in an update are sent to once, in first-occurrence order
            peers.set(vec![peer2.clone(), peer1.clone(), peer2.clone()]);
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
            let spent = key(2);
            let peers = with_peers(vec![stale.clone(), spent.clone()]);
            let mut limited = LimitedSender::new(
                sender,
                quota_per_second(1),
                context.child("limiter"),
                peers.clone(),
            );

            // Let `stale` refill before using the only cell for `spent`
            limited
                .try_send(Recipients::One(stale.clone()), IoBuf::from(b"hello"), false)
                .unwrap();
            context.sleep(Duration::from_secs(1)).await;
            limited
                .try_send(Recipients::One(spent.clone()), IoBuf::from(b"hello"), false)
                .unwrap();

            // Addressing all peers without a membership update does not prune
            limited.available(Recipients::All).unwrap();
            assert_eq!(limited.state.lock().rate_limit.len(), 2);

            // Reading the updated list prunes `stale` but keeps `spent`
            peers.set(vec![stale, spent.clone()]);
            limited.available(Recipients::All).unwrap();
            assert_eq!(limited.state.lock().rate_limit.len(), 1);
            assert!(limited.available(Recipients::One(spent)).is_err());
        });
    }

    #[test]
    fn targeted_sends_prune_replenished_peers() {
        Runner::default().start(|context| async move {
            let sender = MockSender::new();
            let peers = PeerList::default();
            let mut limited =
                LimitedSender::new(sender, quota_per_second(1), context.child("limiter"), peers);

            // Send to many peers without ever broadcasting
            let per_round = 128u64;
            for round in 0..2 {
                if round == 1 {
                    context.sleep(Duration::from_secs(2)).await;
                }
                for i in 0..per_round {
                    let peer = key(round * per_round + i);
                    limited
                        .try_send(Recipients::One(peer), IoBuf::from(b"hello"), false)
                        .unwrap();

                    // Pruning at 128 kept every peer. The next pass runs at 256 and removes
                    // the first 128 peers, whose quotas have refilled
                    if round == 1 && i == 0 {
                        assert_eq!(limited.state.lock().rate_limit.len(), 129);
                    }
                    if round == 1 && i == per_round - 1 {
                        assert_eq!(limited.state.lock().rate_limit.len(), 128);
                        assert_eq!(limited.state.lock().prune_at, 256);
                        assert!(limited.available(Recipients::One(key(per_round))).is_err());
                    }
                }
            }
        });
    }
}
