use crate::p2p::{score::Score, wire};
use ahash::{AHashMap, AHashSet};
use commonware_p2p::{Recipients, SendError, Sender, utils::codec::WrappedSender};
use commonware_runtime::{
    Clock, Metrics,
    telemetry::metrics::{
        EncodeStruct, GaugeExt, GaugeFamily, Histogram, MetricsExt as _,
        histogram::Buckets,
        status::{self, Status},
    },
};
use commonware_utils::{
    Array, NonZeroDuration, PrioritySet, Span, SystemTimeExt,
    sampling::{WeightedIndex, WithoutReplacement},
};
use rand::RngExt as _;
use rand_core::Rng;
use std::{
    collections::hash_map::Entry,
    mem,
    time::{Duration, SystemTime},
};
use tracing::debug;

/// Minimum retry delay after a failed submission. A rejected or closed submission spends no quota,
/// so a shorter delay would let the fetcher poll a failing sender almost continuously. Another
/// wake time can still start a scan sooner.
const MIN_FAILED_SUBMISSION_DELAY: Duration = Duration::from_millis(1);

/// When a fetcher with pending keys may next scan for peers.
#[derive(Clone, Copy)]
enum Waiter {
    /// Scan whenever a pending key is due.
    Ready,
    /// Scan no earlier than the deadline.
    Until(SystemTime),
    /// The last scan found no time at which another scan can succeed. Stay idle until an
    /// external change makes the fetcher [Waiter::Ready].
    Parked,
}

/// Per-peer label.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeStruct)]
struct Peer<N: Array> {
    peer: N,
}

/// Unique identifier for a request.
///
/// The first attempt to send a request draws a random starting ID. Each attempt that is not
/// rate-limited increments the ID, wrapping to zero after `u64::MAX`. A rate-limited attempt
/// does not change it. With fresh randomness after a restart, a response to a request sent
/// before the restart is unlikely to match the ID of a new request.
pub type ID = u64;

/// The order in which pending keys are tried. Fields compare in declaration order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Order {
    /// Whether the key has retry priority. Fresh keys come first.
    retry: bool,
    /// The earliest time the key may be attempted.
    deadline: SystemTime,
    /// The key's position in the queue. It orders keys of one class with equal deadlines.
    sequence: u64,
}

/// Tracks an active request that has been sent to a peer.
struct ActiveRequest<N, Key> {
    key: Key,
    peer: N,
    start: SystemTime,
}

/// Throughput scores for the latest tracked peer set, sorted by peer name.
/// Local and blocked peers have zero sampling weight.
struct Participants<N> {
    peers: Vec<(N, Score)>,
    weights: WeightedIndex,
}

impl<N: Array> Participants<N> {
    fn index(&self, peer: &N) -> Option<usize> {
        self.peers.binary_search_by(|(p, _)| p.cmp(peer)).ok()
    }

    /// Intersects a peer set with eligible participants, returning indices sorted by peer name.
    fn eligible_subset(&self, peers: &AHashSet<N>) -> Vec<usize> {
        // Target sets can retain many peers that are no longer participants. Look each one up
        // only while the estimated lookup work stays below one scan of the participants, so a
        // large set costs at most that scan.
        let lookup_steps = self.peers.len().checked_ilog2().unwrap_or(0) as usize + 1;
        if peers.len().saturating_mul(lookup_steps) < self.peers.len() {
            let mut indices: Vec<_> = peers
                .iter()
                .filter_map(|peer| self.index(peer))
                .filter(|&index| self.weights.weight(index) != 0)
                .collect();
            indices.sort_unstable();
            indices
        } else {
            self.peers
                .iter()
                .enumerate()
                .filter(|(index, (peer, _))| {
                    self.weights.weight(*index) != 0 && peers.contains(peer)
                })
                .map(|(index, _)| index)
                .collect()
        }
    }
}

/// The pool for one selection: every eligible participant, or a subset of them.
enum Candidates {
    /// Uses the shared participant index.
    All,
    /// Uses these participant indices, sorted by peer name.
    Subset(Vec<usize>),
}

impl Candidates {
    /// Starts one send loop, borrowing the shared index or building an index over the subset.
    fn select(self, shared: &mut WeightedIndex) -> Selection<'_> {
        let (peers, draws) = match self {
            Self::All => (None, shared.without_replacement()),
            Self::Subset(peers) => {
                debug_assert!(!peers.is_empty(), "subset must have a peer to try");

                // Sample the subset from its own index so weighted and uniform draws both stay
                // within it. Building it and excluding failed sends touch only these peers and
                // leave the shared index unchanged.
                let weights = WeightedIndex::new(peers.iter().map(|&index| shared.weight(index)));
                (Some(peers), weights.into_without_replacement())
            }
        };
        Selection { peers, draws }
    }
}

/// A send loop's remaining candidates, with temporary exclusions owned by the sampler.
struct Selection<'a> {
    /// Participant index for each subset position, or `None` for the shared index.
    peers: Option<Vec<usize>>,
    /// Draws that cannot repeat a peer within this selection.
    draws: WithoutReplacement<'a>,
}

impl Selection<'_> {
    /// Draws an eligible participant using the retry mixture, without repeating a previous draw.
    fn next<R: Rng>(&mut self, rng: &mut R, retries: u32) -> Option<usize> {
        if self.draws.is_empty() {
            return None;
        }

        // After `r` unresolved requests, each remaining peer has probability
        // 4 * w / ((r + 4) * sum(w)) + r / ((r + 4) * remaining_peers).
        let index = if rng.random_range(0..u64::from(retries) + 4) < 4 {
            self.draws.sample(rng)?
        } else {
            self.draws.sample_uniform(rng)?
        };
        Some(self.peers.as_ref().map_or(index, |peers| peers[index]))
    }
}

/// Configuration for the fetcher.
pub struct Config<N: Array> {
    /// Local identity of the participant (if any).
    pub me: Option<N>,

    /// Maximum wait for a response.
    pub fetch_timeout: NonZeroDuration,

    /// Delay before retrying an unresolved fetch. The retry deadline after a failed submission
    /// uses the longer of this delay and [`MIN_FAILED_SUBMISSION_DELAY`].
    pub retry_delay: Duration,

    /// Whether requests are sent with priority over other network messages.
    pub priority_requests: bool,
}

/// Maintains requests for data from other peers, called fetches.
///
/// Fetches may be in one of two states:
/// - Active: Sent to a peer and waiting for a response until the request deadline.
/// - Pending: Waiting to be sent, either immediately or after the retry delay.
///
/// An unresolved attempt returns to the pending queue after the retry delay.
///
/// # Peer Selection
///
/// A fetch without targets may use any peer of the latest tracked peer set, whether primary or
/// secondary. A fetch with targets may use only those targets in that set, and a target outside
/// it is skipped until a later set includes it.
///
/// The first attempt samples in proportion to throughput scores. After `r` unresolved requests,
/// sampling uses those weights with probability `4 / (r + 4)` and is uniform otherwise. When a
/// send fails or the selected peer is rate-limited, the fetcher tries another eligible peer until
/// the request is sent or every eligible peer has been tried. One call to `fetch` tries each peer
/// at most once, for all due keys together. A later call can pick the same peer again. Local send
/// failures and rate limits do not change scores or advance the retry count.
///
/// # Targets
///
/// Peers can be registered as "targets" for specific keys, restricting fetches to only those
/// peers. Targets represent "the only peers who might eventually have the data". There is no
/// fallback to other peers: if all targets are unavailable, the fetch waits for them.
///
/// Targets persist through transient failures (timeout, "no data" response, send failure) since
/// the peer might be slow or might receive the data later, and are cleared when the fetch ends. A
/// blocked target is skipped until the network unblocks it, so a fetch whose every target is
/// blocked stays outstanding and resumes once one of them is unblocked.
pub struct Fetcher<E, N, Key>
where
    E: Clock + Rng + Metrics,
    N: Array,
    Key: Span,
{
    context: E,

    // Peer management
    /// Local identity (to exclude from requests)
    me: Option<N>,
    /// Peers the network currently blocks, replaced wholesale on every update.
    blocked: AHashSet<N>,
    /// Peers of the latest tracked peer set and their throughput scores. Sorting by peer name
    /// keeps weighted draws reproducible for a given random source.
    participants: Participants<N>,

    // Request tracking
    /// Next request ID, or `None` until the first send attempt draws a random one.
    request_id: Option<ID>,
    /// Active requests ordered by deadline (ID -> deadline)
    active: PrioritySet<ID, SystemTime>,
    /// Request data for active requests (ID -> request details)
    requests: AHashMap<ID, ActiveRequest<N, Key>>,

    // Config
    /// Maximum wait for a response.
    fetch_timeout: NonZeroDuration,

    /// Manages pending requests. When a request is registered (for both the first time and after
    /// a retry), it is added to this set.
    pending: PrioritySet<Key, Order>,

    /// Next sequence number for pending requests.
    pending_sequence: u64,

    /// When the next scan may run. A scan that sends nothing sets it, and a change to the queue,
    /// the targets or the peers resets it to [Waiter::Ready].
    waiter: Waiter,

    /// Delay before retrying an unresolved fetch. The retry deadline after a failed submission
    /// uses the longer of this delay and [`MIN_FAILED_SUBMISSION_DELAY`].
    retry_delay: Duration,

    /// Whether requests are sent with priority over other network messages
    priority_requests: bool,

    /// Per-key target peers restricting which peers are used to fetch each key.
    /// Only target peers are tried, waiting for them if unavailable. There is no
    /// fallback to other peers. Targets persist through transient failures and are
    /// cleared when the fetch ends. Blocked targets are skipped until unblocked.
    targets: AHashMap<Key, AHashSet<N>>,

    /// Number of dispatched requests that left each key unresolved, saturating at `u32::MAX`.
    retries: AHashMap<Key, u32>,

    /// Sampling weight from the throughput score of each peer in the latest tracked peer set.
    /// A peer appears once its performance is recorded after it joins the set.
    performance: GaugeFamily<Peer<N>>,

    /// Status of request creation attempts (Success when eligible peers exist, Dropped otherwise)
    requests_created: status::Counter,

    /// Status of individual network requests sent to peers
    requests_sent: status::Counter,

    /// Histogram of useful response durations
    resolves: Histogram,
}

impl<E, N, Key> Fetcher<E, N, Key>
where
    E: Clock + Rng + Metrics,
    N: Array,
    Key: Span,
{
    /// Creates a new fetcher.
    pub fn new(context: E, config: Config<N>) -> Self {
        let performance = context.family(
            "peer_performance",
            "Per-peer throughput score expressed as a sampling weight",
        );
        let requests_created =
            context.family("requests_created", "Status of request creation attempts");
        let requests_sent = context.family(
            "requests_sent",
            "Status of individual network requests sent to peers",
        );
        let resolves = context.histogram(
            "resolves",
            "Number and duration of useful responses",
            Buckets::NETWORK,
        );
        Self {
            context,
            me: config.me,
            blocked: AHashSet::new(),
            participants: Participants {
                peers: Vec::new(),
                weights: WeightedIndex::new([]),
            },
            request_id: None,
            active: PrioritySet::new(),
            requests: AHashMap::new(),
            fetch_timeout: config.fetch_timeout,
            pending: PrioritySet::new(),
            pending_sequence: 0,
            waiter: Waiter::Ready,
            retry_delay: config.retry_delay,
            priority_requests: config.priority_requests,
            targets: AHashMap::new(),
            retries: AHashMap::new(),
            performance,
            requests_created,
            requests_sent,
            resolves,
        }
    }

    /// Records useful bytes and their charged duration. Failures contribute zero bytes.
    fn update_performance(&mut self, participant: &N, elapsed: Duration, bytes: usize) {
        let Some(index) = self.participants.index(participant) else {
            return;
        };
        let score = &mut self.participants.peers[index].1;
        score.record(elapsed, bytes);
        let next = score.weight();

        // A score change must not make a local or blocked peer selectable.
        self.participants
            .weights
            .update(index, |weight| if weight == 0 { 0 } else { next });
        let _ = self.performance.get_or_create_by(participant).try_set(next);
    }

    /// Returns the key's eligible pool and retry count, or `None` when the key has no eligible
    /// peer.
    fn candidates(&self, key: &Key) -> Option<(Candidates, u32)> {
        let candidates = if let Some(targets) = self.targets.get(key) {
            let peers = self.participants.eligible_subset(targets);
            if peers.is_empty() {
                return None;
            }
            Candidates::Subset(peers)
        } else {
            // Eligible peers always have positive weight, so a zero total here means the
            // peer set is empty or contains only self and blocked peers.
            if self.participants.weights.total() == 0 {
                return None;
            }
            Candidates::All
        };
        let retries = self.retries.get(key).copied().unwrap_or(0);
        Some((candidates, retries))
    }

    #[cfg(test)]
    fn get_eligible_peers(&mut self, key: &Key) -> Vec<N> {
        let Some((candidates, retries)) = self.candidates(key) else {
            return Vec::new();
        };
        let mut peers = Vec::new();
        let mut selection = candidates.select(&mut self.participants.weights);
        while let Some(index) = selection.next(&mut self.context, retries) {
            peers.push(self.participants.peers[index].0.clone());
        }
        peers
    }

    /// Attempts to send a fetch request for a pending key.
    ///
    /// Tries due keys in priority order until a send succeeds. For each key, tries eligible peers
    /// in selection order. On success, the key moves from pending to active. On failure, the key
    /// remains pending for retry.
    ///
    /// Each pass tries each eligible peer at most once across all due keys. A rejection, a closed
    /// sender or an accepted submission that omits the selected peer counts as a local failure.
    /// After the pass, the fetcher moves the first key with a local failure that is still pending
    /// behind the other due keys. It gives that key retry priority and the pass start time as its
    /// deadline. This leaves the retry count and peer scores unchanged. A key skipped only for
    /// quota keeps its place.
    ///
    /// If no submission succeeds for its selected peer, the fetcher wakes at the earliest future
    /// key deadline, quota refill or retry deadline. After a local failure, the retry deadline is
    /// the longer of `retry_delay` and 1 ms after the pass. The fetcher waits for an external
    /// change if it has no deadline or if the pass starts at the clock limit and the next deadline
    /// is also at the limit.
    pub fn fetch<NetS: Sender<Name = N>>(
        &mut self,
        sender: &mut WrappedSender<NetS, wire::Message<Key>>,
    ) {
        self.waiter = Waiter::Ready;

        // Track independent retry opportunities. Without a future deadline, rate-limited peer,
        // or failed submission, the queue waits for an external change.
        let now = self.context.current();
        let mut next_deadline: Option<SystemTime> = None;

        // The first key with a failed submission in this pass, ignoring rate limits
        let mut first_failed: Option<Key> = None;

        let mut sent = None;
        let mut tried = AHashSet::new();
        for (key, order) in self.pending.iter() {
            // Each key must wait for its own deadline. Preserve the earliest future wakeup. Every
            // entry after a future retry is a retry with the same or a later deadline, so the scan
            // ends there. A future fresh key can precede due retries after the clock steps back,
            // so the scan continues past it.
            let deadline = order.deadline;
            if deadline > now {
                next_deadline = Some(next_deadline.map_or(deadline, |next| next.min(deadline)));
                if order.retry {
                    break;
                }
                continue;
            }

            // Skip keys with no eligible peers
            let Some((candidates, retries)) = self.candidates(key) else {
                self.requests_created.inc(Status::Dropped);
                continue;
            };

            // Mark that an eligible peer was found
            self.requests_created.inc(Status::Success);

            // Select only from the eligible peers that this call has not tried, and skip the key
            // when none is left. Every index in `tried` has positive weight, and each selection
            // restores the shared index when it ends, so comparing counts is exact.
            let candidates = match candidates {
                pool if tried.is_empty() => pool,
                Candidates::All if tried.len() == self.participants.weights.positive() => continue,
                Candidates::All => Candidates::Subset(
                    (0..self.participants.peers.len())
                        .filter(|index| {
                            self.participants.weights.weight(*index) != 0 && !tried.contains(index)
                        })
                        .collect(),
                ),
                Candidates::Subset(mut peers) => {
                    peers.retain(|index| !tried.contains(index));
                    if peers.is_empty() {
                        continue;
                    }
                    Candidates::Subset(peers)
                }
            };

            // If sending fails, try another eligible peer until one accepts the request.
            let mut selection = candidates.select(&mut self.participants.weights);
            while let Some(index) = selection.next(&mut self.context, retries) {
                let peer = self.participants.peers[index].0.clone();

                // Attempt send; an accepted send spends quota
                let id = self.request_id.unwrap_or_else(|| self.context.next_u64());
                let message = wire::Message {
                    id,
                    payload: wire::Payload::Request(key.clone()),
                };
                let result = sender.try_send(
                    Recipients::One(peer.clone()),
                    message,
                    self.priority_requests,
                );
                if let Err(SendError::Limited(not_until)) = result {
                    // Peer is rate-limited, so keep the unused ID and track earliest retry time
                    self.request_id = Some(id);
                    tried.insert(index);
                    next_deadline =
                        Some(next_deadline.map_or(not_until, |next| next.min(not_until)));
                    continue;
                }
                self.request_id = Some(id.wrapping_add(1));

                // Track the request only if the accepted submission includes the selected peer
                if result
                    .as_ref()
                    .is_ok_and(|recipients| recipients.contains(&peer))
                {
                    // Accepted locally (including backoff), so move from pending to active
                    self.requests_sent.inc(Status::Success);
                    let now = self.context.current();
                    sent = Some((key.clone(), id, peer, now));
                    break;
                }

                // The submission failed or did not include the peer, so try the next peer
                tried.insert(index);
                self.requests_sent.inc(Status::Dropped);
                if first_failed.is_none() {
                    first_failed = Some(key.clone());
                }
                debug!(?peer, ?result, "request not submitted to peer");
            }
            if sent.is_some() {
                break;
            }
        }

        // Move the first key with a failed submission behind the other due keys, so the next pass
        // tries them first. Its retry count does not change. Only the first key moves: if a later
        // failed key moved too, the two would keep their order and could fail the same way in
        // every pass.
        if let Some(key) = &first_failed
            && sent.as_ref().is_none_or(|(sent, ..)| sent != key)
        {
            let order = Order {
                retry: true,
                deadline: now,
                sequence: self.next_sequence(),
            };
            self.pending.put(key.clone(), order);
        }

        if let Some((key, id, peer, start)) = sent {
            assert!(self.pending.remove(&key));
            let deadline = start
                .checked_add(self.fetch_timeout.get())
                .expect("time overflowed");
            self.active.put(id, deadline);
            self.requests.insert(id, ActiveRequest { key, peer, start });
            return;
        }

        // A failed submission adds a retry deadline. The delay has a minimum because a rejected or
        // closed submission spends no quota. A closed sender is retried in the same way: the engine
        // stops when its receiver closes.
        if first_failed.is_some() {
            let delay = self.retry_delay.max(MIN_FAILED_SUBMISSION_DELAY);
            let retry = self.context.current().saturating_add_ext(delay);
            next_deadline = Some(next_deadline.map_or(retry, |next| next.min(retry)));
        }

        // Without a wake time, wait for an external change. Also park when the scan started at
        // the clock limit and its next wake time is the limit. If the clock stays there, an
        // immediate retry would repeat the failed scan.
        self.waiter = match next_deadline {
            Some(deadline) if deadline < SystemTime::limit() || now < SystemTime::limit() => {
                Waiter::Until(deadline)
            }
            _ => Waiter::Parked,
        };
    }

    /// Retains only the fetches whose keys satisfy the predicate.
    pub fn retain(&mut self, predicate: impl Fn(&Key) -> bool) {
        for (id, _) in self.requests.extract_if(|_, req| !predicate(&req.key)) {
            self.active.remove(&id);
        }
        self.pending.retain(&predicate);
        self.targets.retain(|k, _| predicate(k));
        self.retries.retain(|k, _| predicate(k));

        // Clear waiter since the key that caused it may have been removed
        self.waiter = Waiter::Ready;
    }

    /// Takes the next pending sequence number.
    const fn next_sequence(&mut self) -> u64 {
        let sequence = self.pending_sequence;
        self.pending_sequence = sequence
            .checked_add(1)
            .expect("pending sequence must not overflow");
        sequence
    }

    /// Enqueues `key` as a fresh request or a retry due at `deadline`.
    fn add_pending(&mut self, key: Key, retry: bool, deadline: SystemTime) {
        assert!(!self.pending.contains(&key));

        // Each key takes the next sequence number, so keys of the same class and deadline are
        // tried in arrival order.
        let sequence = self.next_sequence();

        // An earlier scan may have parked the fetcher or set a later deadline, and this key can
        // be servable sooner.
        self.waiter = Waiter::Ready;
        self.pending.put(
            key,
            Order {
                retry,
                deadline,
                sequence,
            },
        );
    }

    /// Adds a fresh key to the pending queue, ahead of retries.
    ///
    /// # Panics
    ///
    /// Panics if the key is already pending.
    pub fn add_ready(&mut self, key: Key) {
        self.add_pending(key, false, self.context.current());
    }

    /// Schedules another attempt after a dispatched request did not resolve the key, advancing
    /// its retry count.
    ///
    /// # Panics
    ///
    /// Panics if the key is already pending.
    pub fn add_retry(&mut self, key: Key) {
        assert!(!self.pending.contains(&key));
        let retries = self.retries.entry(key.clone()).or_default();
        *retries = retries.saturating_add(1);
        let deadline = self.context.current() + self.retry_delay;
        self.add_pending(key, true, deadline);
    }

    /// Returns the time at which the next scan of the pending queue is due. Returns `None` if
    /// the queue is empty or the fetcher is parked.
    ///
    /// When no scan has set a wake time, this is the deadline of the first pending key. Fresh
    /// keys come first, so after the clock steps back, a fresh key that is not yet due delays a
    /// due retry until that key is due.
    pub fn get_pending_deadline(&self) -> Option<SystemTime> {
        // Pending may be emptied by cancel/retain
        if self.pending.is_empty() {
            return None;
        }

        match self.waiter {
            Waiter::Ready => self.pending.peek().map(|(_, order)| order.deadline),
            Waiter::Until(deadline) => Some(deadline),
            Waiter::Parked => None,
        }
    }

    /// Returns the deadline for the next active request timeout.
    pub fn get_active_deadline(&self) -> Option<SystemTime> {
        self.active.peek().map(|(_, deadline)| *deadline)
    }

    /// Removes and returns the key with the next request timeout.
    ///
    /// Targets are not removed on timeout.
    pub fn pop_active(&mut self) -> Option<Key> {
        // Pop the next deadline
        let (id, _) = self.active.pop()?;

        // Remove the expired request and charge its peer for failing to serve it.
        let req = self.requests.remove(&id)?;
        self.update_performance(
            &req.peer,
            self.fetch_timeout.get().saturating_add(self.retry_delay),
            0,
        );

        Some(req.key)
    }

    /// Processes a response from a peer.
    ///
    /// Removes the matching request and returns its key and network response time. For a data
    /// response, the caller must report it with [`Self::record_response`] after the consumer
    /// decides it should be attributed to the peer.
    ///
    /// Targets are not removed here. The caller clears them when the logical fetch completes or
    /// is ignored. On invalid data, the caller blocks the peer, which is then skipped until the
    /// network unblocks it.
    ///
    /// Note that this matches responses against the peer a request was already sent to. A later
    /// `reconcile()` call may remove that peer from the candidate pool for future sends, but it
    /// does not retroactively invalidate the in-flight request.
    pub fn pop_response(&mut self, id: ID, peer: &N) -> Option<(Key, Duration)> {
        let req = match self.requests.entry(id) {
            Entry::Occupied(entry) if &entry.get().peer == peer => entry.remove(),
            _ => return None,
        };
        self.active.remove(&id);
        let elapsed = self
            .context
            .current()
            .duration_since(req.start)
            .unwrap_or_default();
        Some((req.key, elapsed))
    }

    /// Attributes a received data response to its serving peer.
    ///
    /// Record only responses the consumer judged complete or partially useful, and record each
    /// network response once, even when local subscribers reuse it.
    pub fn record_response(&mut self, peer: &N, elapsed: Duration, bytes: usize) {
        self.update_performance(peer, elapsed, bytes);
        self.resolves.observe(elapsed.as_secs_f64());
    }

    /// Processes a response indicating that the peer does not have the requested data.
    ///
    /// Records zero useful bytes and charges the elapsed wait plus the retry delay.
    pub fn pop_missing(&mut self, id: ID, peer: &N) -> Option<Key> {
        let (key, elapsed) = self.pop_response(id, peer)?;
        self.update_performance(peer, elapsed.saturating_add(self.retry_delay), 0);
        Some(key)
    }

    /// Reconciles the peers available to future fetches with the latest tracked peer set.
    pub fn reconcile(&mut self, peers: &[N]) {
        // A stable, duplicate-free peer order makes both sampling modes reproducible.
        let mut peers = peers.to_vec();
        peers.sort_unstable();
        peers.dedup();

        // One pass over both sorted rosters classifies every peer. Retained peers keep their
        // throughput history. New or rejoining peers start without observations, at the
        // minimum weight. Departed peers leave the performance metric.
        let mut previous = mem::take(&mut self.participants.peers)
            .into_iter()
            .peekable();
        let mut merged = Vec::with_capacity(peers.len());
        for peer in peers {
            while let Some((departed, _)) = previous.next_if(|(p, _)| *p < peer) {
                self.performance.remove_by(&departed);
            }
            let score = previous
                .next_if(|(p, _)| *p == peer)
                .map_or_else(Score::default, |(_, score)| score);
            merged.push((peer, score));
        }
        for (departed, _) in previous {
            self.performance.remove_by(&departed);
        }
        let peers = merged;

        // Local and blocked peers retain their roster entries but are excluded from
        // both sampling modes. Unblocking can restore their current weights in place.
        let weights = WeightedIndex::new(peers.iter().map(|(peer, score)| {
            if self.me.as_ref() == Some(peer) || self.blocked.contains(peer) {
                0
            } else {
                score.weight()
            }
        }));
        self.participants = Participants { peers, weights };

        // Clear waiter (may no longer apply)
        self.waiter = Waiter::Ready;
    }

    /// Replaces the set of peers the network currently blocks.
    ///
    /// Blocked peers keep their place in any target sets and are skipped until
    /// a later update no longer lists them. Clears the waiter, since an
    /// unblocked peer may make a waiting fetch servable.
    pub fn set_blocked(&mut self, blocked: impl IntoIterator<Item = N>) {
        let blocked: AHashSet<N> = blocked.into_iter().collect();
        for peer in self.blocked.symmetric_difference(&blocked) {
            if self.me.as_ref() == Some(peer) {
                continue;
            }
            if let Some(index) = self.participants.index(peer) {
                let weight = if blocked.contains(peer) {
                    0
                } else {
                    self.participants.peers[index].1.weight()
                };
                self.participants.weights.set(index, weight);
            }
        }
        self.blocked = blocked;
        self.waiter = Waiter::Ready;
    }

    /// Add target peers for fetching a key.
    ///
    /// Targets are added to any existing targets for this key.
    ///
    /// Clears the waiter to allow immediate retry if the fetch was blocked waiting for targets.
    pub fn add_targets(&mut self, key: Key, peers: impl IntoIterator<Item = N>) {
        self.targets.entry(key).or_default().extend(peers);

        // Clear waiter to allow retry with new targets
        self.waiter = Waiter::Ready;
    }

    /// Clear targeting for a key.
    ///
    /// If there is an ongoing fetch for this key, it will try any available peer instead
    /// of being restricted to targets. Its retry count is preserved.
    ///
    /// Clears the waiter to allow immediate retry with any available peer.
    pub fn clear_targets(&mut self, key: &Key) {
        self.targets.remove(key);

        // Clear waiter to allow retry without targets
        self.waiter = Waiter::Ready;
    }

    /// Drops the targets and peer-selection history of a key whose fetch has ended.
    pub fn clear(&mut self, key: &Key) {
        self.targets.remove(key);
        self.retries.remove(key);
    }

    /// Returns whether a key has targets set.
    pub fn has_targets(&self, key: &Key) -> bool {
        self.targets.contains_key(key)
    }

    /// Returns the number of fetches.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.pending.len() + self.requests.len()
    }

    /// Returns the number of pending fetches.
    pub fn len_pending(&self) -> usize {
        self.pending.len()
    }

    /// Returns the number of active fetches.
    pub fn len_active(&self) -> usize {
        self.requests.len()
    }

    /// Returns true if the fetch is in progress.
    #[cfg(test)]
    pub fn contains(&self, key: &Key) -> bool {
        self.requests.values().any(|req| &req.key == key) || self.pending.contains(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::mocks::Key as MockKey;
    use commonware_actor::{Feedback, Unreliable};
    use commonware_codec::DecodeExt as _;
    use commonware_cryptography::{
        Signer,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_p2p::{
        Recipients, UnlimitedSender,
        utils::limited::{self, PeerList},
    };
    use commonware_runtime::{
        Clock, IoBufs, Quota, Runner as _, Supervisor as _,
        deterministic::{self, Context, Runner},
        telemetry::metrics::metric_samples,
    };
    use commonware_utils::{NZDuration, NZU32, sync::RwLock};
    use std::{
        collections::BTreeMap,
        slice,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    // Submits a message through `sender` without rate limiting and maps its feedback to the result
    // of a send
    fn submit<S: UnlimitedSender>(
        sender: &mut S,
        recipients: Recipients<S::Name>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Result<Vec<S::Name>, SendError> {
        let peers = match &recipients {
            Recipients::All => Vec::new(),
            Recipients::Some(peers) => peers.clone(),
            Recipients::One(peer) => vec![peer.clone()],
        };
        match sender.send(recipients, message, priority) {
            Unreliable::Outcome(Feedback::Ok | Feedback::Backoff) => Ok(peers),
            Unreliable::Outcome(Feedback::Closed) => Err(SendError::Closed),
            Unreliable::Rejected => Err(SendError::Rejected),
        }
    }

    #[derive(Default, Clone, Debug)]
    struct FailMockSenderInner;

    impl UnlimitedSender for FailMockSenderInner {
        type Name = PublicKey;

        fn send(
            &mut self,
            _recipients: Recipients<Self::Name>,
            _message: impl Into<IoBufs> + Send,
            _priority: bool,
        ) -> Unreliable<Feedback> {
            Unreliable::Rejected
        }
    }

    // Mock sender that fails
    #[derive(Default, Clone, Debug)]
    struct FailMockSender(FailMockSenderInner);

    impl Sender for FailMockSender {
        type Name = PublicKey;

        fn try_send(
            &mut self,
            recipients: Recipients<Self::Name>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Result<Vec<Self::Name>, SendError> {
            submit(&mut self.0, recipients, message, priority)
        }
    }

    // Mock sender that succeeds
    #[derive(Default, Clone, Debug)]
    struct SuccessMockSenderInner;

    impl UnlimitedSender for SuccessMockSenderInner {
        type Name = PublicKey;

        fn send(
            &mut self,
            recipients: Recipients<Self::Name>,
            _message: impl Into<IoBufs> + Send,
            _priority: bool,
        ) -> Unreliable<Feedback> {
            match recipients {
                Recipients::One(_) => Unreliable::new(Feedback::Ok),
                _ => unimplemented!(),
            }
        }
    }

    // Mock sender that succeeds
    #[derive(Default, Clone, Debug)]
    struct SuccessMockSender(SuccessMockSenderInner);

    impl Sender for SuccessMockSender {
        type Name = PublicKey;

        fn try_send(
            &mut self,
            recipients: Recipients<Self::Name>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Result<Vec<Self::Name>, SendError> {
            submit(&mut self.0, recipients, message, priority)
        }
    }

    fn create_test_fetcher(context: Context) -> Fetcher<Context, PublicKey, MockKey> {
        let public_key = PrivateKey::from_seed(0).public_key();
        let config = Config {
            me: Some(public_key),
            fetch_timeout: NZDuration!(Duration::from_secs(5)),
            retry_delay: Duration::from_millis(100),
            priority_requests: false,
        };

        Fetcher::new(context, config)
    }

    /// Returns a fetcher waiting for a target outside its peer set, plus an eligible peer.
    fn create_unservable_fetcher(
        context: &Context,
    ) -> (Fetcher<Context, PublicKey, MockKey>, PublicKey) {
        let public_key = PrivateKey::from_seed(0).public_key();
        let peer = PrivateKey::from_seed(1).public_key();
        let missing_peer = PrivateKey::from_seed(2).public_key();
        let config = Config {
            me: Some(public_key.clone()),
            fetch_timeout: NZDuration!(Duration::from_secs(5)),
            retry_delay: Duration::from_millis(100),
            priority_requests: false,
        };
        let mut fetcher = Fetcher::new(context.child("fetcher"), config);
        fetcher.reconcile(&[public_key, peer.clone()]);
        fetcher.add_targets(MockKey(1), [missing_peer]);
        fetcher.add_ready(MockKey(1));
        (fetcher, peer)
    }

    /// Registers a request and its timeout for tests that bypass sending.
    fn add_test_active(fetcher: &mut Fetcher<Context, PublicKey, MockKey>, id: ID, key: MockKey) {
        let peer = PrivateKey::from_seed(1).public_key();
        let now = fetcher.context.current();
        let deadline = now + Duration::from_secs(5);
        fetcher.active.put(id, deadline);
        fetcher.requests.insert(
            id,
            ActiveRequest {
                key,
                peer,
                start: now,
            },
        );
    }

    /// Number of peer selections drawn by statistical selection tests.
    const DRAWS: usize = 1_200;

    fn peer_weight(fetcher: &Fetcher<Context, PublicKey, MockKey>, peer: &PublicKey) -> u64 {
        let index = fetcher.participants.index(peer).unwrap();
        fetcher.participants.peers[index].1.weight()
    }

    /// Counts how often each peer is drawn first for `key` over [`DRAWS`] selections.
    fn first_picks(
        fetcher: &mut Fetcher<Context, PublicKey, MockKey>,
        key: &MockKey,
    ) -> AHashMap<PublicKey, usize> {
        // These draws send no requests, so scores and retry counts stay fixed.
        let mut picks = AHashMap::new();
        for _ in 0..DRAWS {
            let first = fetcher.get_eligible_peers(key)[0].clone();
            *picks.entry(first).or_default() += 1;
        }
        picks
    }

    /// Sends the only pending fetch and returns its request ID and peer.
    fn send_next<S: Sender<Name = PublicKey>>(
        fetcher: &mut Fetcher<Context, PublicKey, MockKey>,
        sender: &mut WrappedSender<S, wire::Message<MockKey>>,
    ) -> (ID, PublicKey) {
        fetcher.fetch(sender);
        assert_eq!(fetcher.len_pending(), 0);
        assert_eq!(fetcher.len_active(), 1);
        let (&id, req) = fetcher.requests.iter().next().unwrap();
        (id, req.peer.clone())
    }

    #[test]
    fn test_retain_function() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Add some keys to pending and active states
            fetcher.add_retry(MockKey(1));
            fetcher.add_retry(MockKey(2));
            fetcher.add_retry(MockKey(3));

            // Add keys to active state by simulating successful fetch
            add_test_active(&mut fetcher, 100, MockKey(10));
            add_test_active(&mut fetcher, 101, MockKey(20));
            add_test_active(&mut fetcher, 102, MockKey(30));

            // Verify initial state
            assert_eq!(fetcher.len(), 6);
            assert_eq!(fetcher.len_pending(), 3);
            assert_eq!(fetcher.len_active(), 3);

            // Retain keys with value <= 10
            fetcher.retain(|key| key.0 <= 10);

            // Check that only keys with value <= 10 remain
            // Pending: MockKey(1), MockKey(2), MockKey(3) all remain (1, 2, 3 <= 10)
            // Active: MockKey(10) remains, MockKey(20) and MockKey(30) removed (20, 30 > 10)
            assert_eq!(fetcher.len(), 4); // Key(1), Key(2), Key(3), Key(10)
            assert_eq!(fetcher.len_pending(), 3); // Key(1), Key(2), Key(3)
            assert_eq!(fetcher.len_active(), 1); // Key(10)

            // Verify specific keys
            assert!(fetcher.pending.contains(&MockKey(1)));
            assert!(fetcher.pending.contains(&MockKey(2)));
            assert!(fetcher.pending.contains(&MockKey(3)));
            assert!(fetcher.requests.values().any(|req| req.key == MockKey(10)));
            assert!(!fetcher.requests.values().any(|req| req.key == MockKey(20)));
            assert!(!fetcher.requests.values().any(|req| req.key == MockKey(30)));
            assert_eq!(fetcher.active.len(), 1);
            assert!(fetcher.active.contains(&100));
        });
    }

    #[test]
    fn test_len_functions() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Initially empty
            assert_eq!(fetcher.len(), 0);
            assert_eq!(fetcher.len_pending(), 0);
            assert_eq!(fetcher.len_active(), 0);

            // Add pending keys
            fetcher.add_retry(MockKey(1));
            fetcher.add_retry(MockKey(2));
            assert_eq!(fetcher.len(), 2);
            assert_eq!(fetcher.len_pending(), 2);
            assert_eq!(fetcher.len_active(), 0);

            // Add active keys
            add_test_active(&mut fetcher, 100, MockKey(10));
            add_test_active(&mut fetcher, 101, MockKey(20));
            assert_eq!(fetcher.len(), 4);
            assert_eq!(fetcher.len_pending(), 2);
            assert_eq!(fetcher.len_active(), 2);

            // Remove one pending key
            assert!(fetcher.pending.remove(&MockKey(1)));
            assert_eq!(fetcher.len(), 3);
            assert_eq!(fetcher.len_pending(), 1);
            assert_eq!(fetcher.len_active(), 2);

            // Remove one active key via retain.
            fetcher.retain(|key| *key != MockKey(10));
            assert_eq!(fetcher.len(), 2);
            assert_eq!(fetcher.len_pending(), 1);
            assert_eq!(fetcher.len_active(), 1);
        });
    }

    #[test]
    fn test_retain_with_empty_collections() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Test retain on empty collections
            fetcher.retain(|_| true);
            assert_eq!(fetcher.len(), 0);

            fetcher.retain(|_| false);
            assert_eq!(fetcher.len(), 0);
        });
    }

    #[test]
    fn test_retain_all_elements_match_predicate() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Add keys
            fetcher.add_retry(MockKey(1));
            fetcher.add_retry(MockKey(2));
            add_test_active(&mut fetcher, 100, MockKey(10));
            add_test_active(&mut fetcher, 101, MockKey(20));

            let initial_len = fetcher.len();

            // Retain all (predicate always returns true)
            fetcher.retain(|_| true);

            // Nothing should be removed
            assert_eq!(fetcher.len(), initial_len);
            assert_eq!(fetcher.len_pending(), 2);
            assert_eq!(fetcher.len_active(), 2);
        });
    }

    #[test]
    fn test_retain_no_elements_match_predicate() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Add keys
            fetcher.add_retry(MockKey(1));
            fetcher.add_retry(MockKey(2));
            add_test_active(&mut fetcher, 100, MockKey(10));
            add_test_active(&mut fetcher, 101, MockKey(20));

            // Retain none (predicate always returns false)
            fetcher.retain(|_| false);

            // Everything should be removed
            assert_eq!(fetcher.len(), 0);
            assert_eq!(fetcher.len_pending(), 0);
            assert_eq!(fetcher.len_active(), 0);
        });
    }

    #[test]
    fn test_retain_drops_selected_keys() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Add keys to both pending and active states
            fetcher.add_retry(MockKey(1));
            fetcher.add_retry(MockKey(2));
            add_test_active(&mut fetcher, 100, MockKey(10));
            add_test_active(&mut fetcher, 101, MockKey(20));

            // Drop a pending key.
            fetcher.retain(|key| *key != MockKey(1));
            assert_eq!(fetcher.len_pending(), 1);
            assert!(!fetcher.contains(&MockKey(1)));

            // Drop an active key.
            fetcher.retain(|key| *key != MockKey(10));
            assert_eq!(fetcher.len_active(), 1);
            assert!(!fetcher.contains(&MockKey(10)));

            // Dropping a non-existent key has no effect.
            let len = fetcher.len();
            fetcher.retain(|key| *key != MockKey(99));
            assert_eq!(fetcher.len(), len);

            // Drop remaining pending key.
            fetcher.retain(|key| *key != MockKey(2));
            assert_eq!(fetcher.len_pending(), 0);

            // Ensure pending deadline is None
            assert!(fetcher.get_pending_deadline().is_none());
        });
    }

    #[test]
    fn test_contains_function() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Initially empty
            assert!(!fetcher.contains(&MockKey(1)));

            // Add to pending
            fetcher.add_retry(MockKey(1));
            assert!(fetcher.contains(&MockKey(1)));

            // Add to active
            add_test_active(&mut fetcher, 100, MockKey(10));
            assert!(fetcher.contains(&MockKey(10)));

            // Test non-existent key
            assert!(!fetcher.contains(&MockKey(99)));

            // Remove from pending
            fetcher.pending.remove(&MockKey(1));
            assert!(!fetcher.contains(&MockKey(1)));

            // Remove from active via retain.
            fetcher.retain(|key| *key != MockKey(10));
            assert!(!fetcher.contains(&MockKey(10)));
        });
    }

    #[test]
    fn test_add_retry_function() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Add first key
            fetcher.add_retry(MockKey(1));
            assert_eq!(fetcher.len_pending(), 1);
            assert!(fetcher.contains(&MockKey(1)));

            // Add second key
            fetcher.add_retry(MockKey(2));
            assert_eq!(fetcher.len_pending(), 2);
            assert!(fetcher.contains(&MockKey(2)));

            // Verify deadline is set
            assert!(fetcher.get_pending_deadline().is_some());
        });
    }

    #[test]
    #[should_panic(expected = "assertion failed")]
    fn test_add_retry_duplicate_panics() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            fetcher.add_retry(MockKey(1));
            // This should panic
            fetcher.add_retry(MockKey(1));
        });
    }

    #[test]
    fn test_get_pending_deadline() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // No deadline when empty
            assert!(fetcher.get_pending_deadline().is_none());

            // Add key and check deadline exists
            fetcher.add_retry(MockKey(1));
            assert!(fetcher.get_pending_deadline().is_some());

            // Adding another key should still leave a deadline
            fetcher.add_retry(MockKey(2));
            assert!(fetcher.get_pending_deadline().is_some());

            // Clear and check no deadline
            fetcher.pending.clear();
            assert!(fetcher.get_pending_deadline().is_none());
        });
    }

    #[test]
    fn test_get_active_deadline() {
        let runner = Runner::default();
        runner.start(|context| async {
            let fetcher = create_test_fetcher(context);

            // No deadline when empty (requester has no timeouts)
            assert!(fetcher.get_active_deadline().is_none());
        });
    }

    #[test]
    fn test_pop_active() {
        let runner = Runner::default();
        runner.start(|context| async {
            let fetcher = create_test_fetcher(context);

            // No active requests, should return None when popping
            // (This tests the case where requester.next() returns None or the active map doesn't contain the key)
            assert!(fetcher.get_active_deadline().is_none());
        });
    }

    #[test]
    fn test_pop_response_defers_peer_rating() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context);
            let local_peer = PrivateKey::from_seed(0).public_key();
            let peer = PrivateKey::from_seed(1).public_key();
            fetcher.reconcile(&[local_peer, peer.clone()]);

            add_test_active(&mut fetcher, 100, MockKey(10));

            // An unrelated response must leave the active request in place.
            assert!(fetcher.pop_response(999, &peer).is_none());
            assert_eq!(fetcher.len_active(), 1);

            // Matching the response retires the request and reports its elapsed time.
            fetcher.context.sleep(Duration::from_millis(20)).await;
            let (key, elapsed) = fetcher.pop_response(100, &peer).expect("matching response");
            assert_eq!(key, MockKey(10));
            assert_eq!(elapsed, Duration::from_millis(20));
            assert_eq!(fetcher.len_active(), 0);

            // Receiving bytes does not score the peer, because the consumer may decide the
            // key became obsolete before inspecting the response. The peer keeps its default
            // weight until the response is attributed to it.
            let initial = Score::default().weight();
            assert_eq!(peer_weight(&fetcher, &peer), initial);
            fetcher.record_response(&peer, elapsed, 1024);
            assert!(peer_weight(&fetcher, &peer) > initial);
        });
    }

    #[test]
    fn test_pop_response_requires_matching_peer() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);
            let peer = PrivateKey::from_seed(1).public_key();
            let other_peer = PrivateKey::from_seed(2).public_key();
            add_test_active(&mut fetcher, 100, MockKey(10));
            add_test_active(&mut fetcher, 101, MockKey(20));

            // A response from another peer leaves the request active
            assert!(fetcher.pop_response(100, &other_peer).is_none());
            assert_eq!(fetcher.len_active(), 2);
            assert!(fetcher.active.contains(&100));
            assert_eq!(
                fetcher.requests.get(&100).map(|req| &req.key),
                Some(&MockKey(10))
            );

            // The matching peer's response removes only that request from tracking
            let (key, _) = fetcher
                .pop_response(100, &peer)
                .expect("matching peer's response must pop the request");
            assert_eq!(key, MockKey(10));
            assert_eq!(fetcher.len_active(), 1);
            assert!(!fetcher.active.contains(&100));
            assert!(fetcher.active.contains(&101));
            assert_eq!(
                fetcher.requests.get(&101).map(|req| &req.key),
                Some(&MockKey(20))
            );

            // A repeated response is ignored
            assert!(fetcher.pop_response(100, &peer).is_none());
            assert_eq!(fetcher.len_active(), 1);
            assert!(fetcher.active.contains(&101));
        });
    }

    #[test]
    fn test_record_response_scores_by_size() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context);
            let local_peer = PrivateKey::from_seed(0).public_key();
            let small = PrivateKey::from_seed(1).public_key();
            let large = PrivateKey::from_seed(2).public_key();
            fetcher.reconcile(&[local_peer, small.clone(), large.clone()]);

            // Equal response times isolate the effect of payload size on the throughput score.
            let elapsed = Duration::from_millis(20);
            fetcher.record_response(&small, elapsed, 1);
            fetcher.record_response(&large, elapsed, 1_000);
            assert!(peer_weight(&fetcher, &large) > peer_weight(&fetcher, &small));

            // Weighted draws must reflect the larger payload's score advantage.
            let picks = first_picks(&mut fetcher, &MockKey(1));
            assert!(picks[&large] > DRAWS * 9 / 10, "{picks:?}");
        });
    }

    #[test]
    fn test_empty_fast_reply_cannot_outrank_real_payload() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context);
            let local_peer = PrivateKey::from_seed(0).public_key();
            let empty = PrivateKey::from_seed(1).public_key();
            let real = PrivateKey::from_seed(2).public_key();
            fetcher.reconcile(&[local_peer, empty.clone(), real.clone()]);

            // Repeated empty replies earn no throughput, while the slower peer serves data.
            for _ in 0..3 {
                fetcher.record_response(&empty, Duration::from_millis(1), 0);
                fetcher.record_response(&real, Duration::from_millis(50), 1024);
            }
            assert_eq!(peer_weight(&fetcher, &empty), 1);
            assert!(peer_weight(&fetcher, &real) > peer_weight(&fetcher, &empty));

            // Selection must favor the peer that actually supplied data.
            let picks = first_picks(&mut fetcher, &MockKey(1));
            assert!(picks[&real] > DRAWS * 9 / 10, "{picks:?}");
        });
    }

    /// Failures charge the wait plus the retry delay, so prompt misses cost less than silence.
    /// A zero retry delay adds no charge beyond the elapsed wait.
    #[test]
    fn test_failures_charge_elapsed_time_and_retry_delay() {
        for (retry_delay, expected) in [
            (Duration::ZERO, [1_024_001, 10_139, 205]),
            (Duration::from_millis(100), [10_139, 5_095, 201]),
            (Duration::from_secs(1), [1_023, 931, 171]),
        ] {
            let weights = [Some(Duration::ZERO), Some(Duration::from_millis(100)), None].map(
                |response_time| {
                    Runner::timed(Duration::from_secs(10)).start(|context| async move {
                        let mut fetcher = create_test_fetcher(context.child("fetcher"));
                        fetcher.retry_delay = retry_delay;
                        let peer = PrivateKey::from_seed(1).public_key();
                        fetcher.reconcile(slice::from_ref(&peer));

                        // The same useful response establishes each peer's initial score.
                        fetcher.record_response(&peer, Duration::from_millis(1), 1024);
                        let initial = peer_weight(&fetcher, &peer);
                        let key = MockKey(1);
                        fetcher.add_ready(key.clone());
                        let mut sender = WrappedSender::new(SuccessMockSender::default());
                        let (id, _) = send_next(&mut fetcher, &mut sender);

                        // Missing replies end the wait when they arrive. Silence lasts until expiry.
                        let elapsed = response_time.unwrap_or(fetcher.fetch_timeout.get());
                        if !elapsed.is_zero() {
                            context.sleep(elapsed).await;
                        }
                        let failed = if response_time.is_some() {
                            fetcher.pop_missing(id, &peer)
                        } else {
                            fetcher.pop_active()
                        };
                        assert_eq!(failed, Some(key.clone()));
                        let weight = peer_weight(&fetcher, &peer);
                        assert!(weight <= initial);

                        // Backoff starts after the failure, in addition to the elapsed request time.
                        fetcher.add_retry(key);
                        assert_eq!(
                            fetcher.get_pending_deadline(),
                            Some(context.current() + retry_delay)
                        );
                        weight
                    })
                },
            );

            // With one success and one failure, halving both averages cancels out. The rate
            // divides the successful payload by the total charged time, plus the base weight.
            assert_eq!(weights, expected, "retry delay: {retry_delay:?}");
            let [immediate, delayed, silent] = weights;
            assert!(immediate > delayed);
            assert!(delayed > silent);
        }
    }

    /// Only successful service supplies evidence of recovery after a failed request.
    #[test]
    fn test_failures_demote_fast_peers_until_successful_service() {
        for timeout in [false, true] {
            Runner::default().start(|context| async move {
                let mut fetcher = create_test_fetcher(context.child("fetcher"));
                let fast = PrivateKey::from_seed(1).public_key();
                let steady = PrivateKey::from_seed(2).public_key();
                fetcher.reconcile(&[fast.clone(), steady.clone()]);

                // Establish a fast history whose preference must disappear after a failure.
                let mut expected = Score::default();
                expected.record(Duration::from_millis(1), 1024);
                fetcher.record_response(&fast, Duration::from_millis(1), 1024);
                fetcher.record_response(&steady, Duration::from_millis(50), 1024);
                let initial = peer_weight(&fetcher, &fast);
                assert!(initial > peer_weight(&fetcher, &steady));

                // Both failures charge zero bytes and the wait plus the retry delay.
                let key = MockKey(1);
                fetcher.add_targets(key.clone(), [fast.clone()]);
                fetcher.add_ready(key.clone());
                let mut sender = WrappedSender::new(SuccessMockSender::default());
                let (id, peer) = send_next(&mut fetcher, &mut sender);
                assert_eq!(peer, fast);
                let elapsed = if timeout {
                    fetcher.fetch_timeout.get()
                } else {
                    Duration::from_millis(100)
                };
                context.sleep(elapsed).await;
                let failed = if timeout {
                    fetcher.pop_active()
                } else {
                    fetcher.pop_missing(id, &peer)
                };
                assert_eq!(failed, Some(key.clone()));
                expected.record(elapsed + fetcher.retry_delay, 0);
                let demoted = expected.weight();
                assert_eq!(peer_weight(&fetcher, &fast), demoted);
                assert!(demoted < peer_weight(&fetcher, &steady));
                fetcher.add_retry(key.clone());

                // Neither waiting nor sampling opportunities improve the peer's score.
                context.sleep(Duration::from_secs(3_600)).await;
                assert_eq!(peer_weight(&fetcher, &fast), demoted);
                let (id, peer) = send_next(&mut fetcher, &mut sender);
                assert_eq!(peer_weight(&fetcher, &fast), demoted);
                context.sleep(Duration::from_millis(1)).await;
                let (_, elapsed) = fetcher.pop_response(id, &peer).unwrap();
                assert_eq!(peer_weight(&fetcher, &fast), demoted);
                fetcher.record_response(&peer, elapsed, 1024);
                expected.record(elapsed, 1024);
                assert_eq!(peer_weight(&fetcher, &fast), expected.weight());
                assert!(expected.weight() > demoted);
                assert!(expected.weight() < initial);
            });
        }
    }

    #[test]
    fn test_reconcile_and_block() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();

            // Test reconcile with peers
            fetcher.reconcile(&[peer1.clone(), peer2.clone()]);

            // A blocked participant is skipped without leaving the participant set.
            fetcher.set_blocked([peer1.clone()]);
            assert_eq!(fetcher.get_eligible_peers(&MockKey(1)), vec![peer2]);
            assert!(fetcher.participants.index(&peer1).is_some());
        });
    }

    /// The performance metric covers only peers of the latest tracked set.
    #[test]
    fn test_reconcile_prunes_departed_peer_performance() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));

            // Key order places one departure on each side of the retained peer, so both
            // removal paths of the roster walk run.
            let mut peers = [1, 2, 3].map(|seed| PrivateKey::from_seed(seed).public_key());
            peers.sort();
            let [low, mid, high] = peers;
            let label = |peer: &PublicKey| format!("peer=\"{peer}\"");
            let exported = || -> BTreeMap<String, u64> {
                metric_samples(&context.encode(), "fetcher_peer_performance")
                    .map(|(labels, value)| (labels.to_string(), value.parse().unwrap()))
                    .collect()
            };
            let expected = |fetcher: &Fetcher<_, _, _>, peers: &[&PublicKey]| {
                peers
                    .iter()
                    .map(|peer| (label(peer), peer_weight(fetcher, peer)))
                    .collect::<BTreeMap<_, _>>()
            };

            // Observed peers are exported with their current weights.
            fetcher.reconcile(&[low.clone(), mid.clone(), high.clone()]);
            fetcher.record_response(&low, Duration::from_millis(10), 1024);
            fetcher.record_response(&mid, Duration::from_millis(20), 1024);
            fetcher.record_response(&high, Duration::from_millis(30), 1024);
            assert_eq!(exported(), expected(&fetcher, &[&low, &mid, &high]));
            let retained = peer_weight(&fetcher, &mid);

            // Send `low` a request that stays outstanding after it departs.
            let mut sender = WrappedSender::new(SuccessMockSender::default());
            fetcher.add_targets(MockKey(1), [low.clone()]);
            fetcher.add_ready(MockKey(1));
            let (id, peer) = send_next(&mut fetcher, &mut sender);
            assert_eq!(peer, low);

            // Departure removes the gauges on both sides of the retained peer. The retained
            // peer keeps its weight through this and an identical reconcile.
            fetcher.reconcile(slice::from_ref(&mid));
            let surviving = expected(&fetcher, &[&mid]);
            assert_eq!(peer_weight(&fetcher, &mid), retained);
            assert_eq!(exported(), surviving);
            fetcher.reconcile(slice::from_ref(&mid));
            assert_eq!(peer_weight(&fetcher, &mid), retained);
            assert_eq!(exported(), surviving);

            // A late response from a departed peer does not revive its gauge.
            assert!(fetcher.pop_response(id, &low).is_some());
            fetcher.record_response(&low, Duration::from_millis(10), 1024);
            assert_eq!(exported(), surviving);

            // A rejoining peer starts without observations and is exported once observed.
            fetcher.reconcile(&[low.clone(), mid.clone()]);
            assert_eq!(peer_weight(&fetcher, &low), Score::default().weight());
            assert_eq!(exported(), surviving);
            fetcher.record_response(&low, Duration::from_millis(10), 1024);
            assert_eq!(exported(), expected(&fetcher, &[&low, &mid]));

            // An empty roster removes every gauge.
            fetcher.reconcile(&[]);
            assert!(exported().is_empty());
            assert_cached_weights(&fetcher);
        });
    }

    #[test]
    fn test_edge_cases_empty_state() {
        let runner = Runner::default();
        runner.start(|context| async {
            let fetcher = create_test_fetcher(context);

            // Test all functions on empty fetcher
            assert_eq!(fetcher.len(), 0);
            assert_eq!(fetcher.len_pending(), 0);
            assert_eq!(fetcher.len_active(), 0);
            assert!(!fetcher.contains(&MockKey(1)));
            assert!(fetcher.get_pending_deadline().is_none());
            assert!(fetcher.get_active_deadline().is_none());
        });
    }

    #[test]
    fn test_retain_edge_cases() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Retain on an empty fetcher is a no-op.
            fetcher.retain(|key| *key != MockKey(1));
            assert_eq!(fetcher.len(), 0);

            // Add key, prune it, then prune it again.
            fetcher.add_retry(MockKey(1));
            fetcher.retain(|key| *key != MockKey(1));
            assert_eq!(fetcher.len(), 0);
            fetcher.retain(|key| *key != MockKey(1));
            assert_eq!(fetcher.len(), 0);
        });
    }

    #[test]
    fn test_retain_preserves_active_state() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Add keys to active with specific IDs
            add_test_active(&mut fetcher, 100, MockKey(1));
            add_test_active(&mut fetcher, 101, MockKey(2));

            // Retain only MockKey(1)
            fetcher.retain(|key| key.0 == 1);

            // Only the active request for MockKey(1) remains
            assert_eq!(fetcher.len_active(), 1);
            assert!(fetcher.requests.values().any(|req| req.key == MockKey(1)));
            assert!(!fetcher.requests.values().any(|req| req.key == MockKey(2)));

            // MockKey(1) keeps its original request ID
            assert!(fetcher.requests.contains_key(&100));
        });
    }

    #[test]
    fn test_mixed_operations() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);

            // Add keys to both pending and active
            fetcher.add_retry(MockKey(1));
            fetcher.add_retry(MockKey(2));
            add_test_active(&mut fetcher, 100, MockKey(10));
            add_test_active(&mut fetcher, 101, MockKey(20));

            assert_eq!(fetcher.len(), 4);

            // Prune one from each collection.
            fetcher.retain(|key| *key != MockKey(1) && *key != MockKey(10));

            assert_eq!(fetcher.len(), 2);

            // Retain only keys <= 20
            fetcher.retain(|key| key.0 <= 20);

            // Should still have MockKey(2) pending and MockKey(20) active
            assert_eq!(fetcher.len(), 2);
            assert!(fetcher.contains(&MockKey(2)));
            assert!(fetcher.contains(&MockKey(20)));

            // Prune all.
            fetcher.retain(|_| false);
            assert_eq!(fetcher.len(), 0);
        });
    }

    #[test]
    fn test_ready_vs_retry() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));

            // Add some keys to pending and active states
            fetcher.add_retry(MockKey(1));
            fetcher.add_ready(MockKey(2));

            // Verify initial state
            assert_eq!(fetcher.len(), 2);
            assert_eq!(fetcher.len_pending(), 2);
            assert_eq!(fetcher.len_active(), 0);

            // Get next (should be the ready key with current time deadline)
            let deadline = fetcher.get_pending_deadline().unwrap();
            assert_eq!(deadline, context.current());

            // Pop key (ready key should come first)
            let (key, _) = fetcher.pending.pop().unwrap();
            assert_eq!(key, MockKey(2));

            // Get next (should be the retry key with delayed deadline)
            let deadline = fetcher.get_pending_deadline().unwrap();
            assert_eq!(deadline, context.current() + Duration::from_millis(100));

            // Pop key
            let (key, _) = fetcher.pending.pop().unwrap();
            assert_eq!(key, MockKey(1));
        });
    }

    #[test]
    fn test_ready_requests_precede_all_retries() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));

            fetcher.add_retry(MockKey(1));
            context.sleep(Duration::from_millis(50)).await;
            fetcher.add_retry(MockKey(2));
            context.sleep(Duration::from_millis(200)).await;
            fetcher.add_ready(MockKey(4));
            fetcher.add_ready(MockKey(3));

            let keys: Vec<_> =
                std::iter::from_fn(|| fetcher.pending.pop().map(|(key, _)| key)).collect();
            assert_eq!(keys, vec![MockKey(4), MockKey(3), MockKey(1), MockKey(2)]);
        });
    }

    /// Retries due at the same instant are fetched in the order they were queued.
    #[test]
    fn test_equal_deadline_retries_preserve_arrival_order() {
        let runner = Runner::default();
        runner.start(|context| async move {
            // One peer accepts every request.
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peer = PrivateKey::from_seed(1).public_key();
            fetcher.reconcile(&[peer]);
            let mut sender = WrappedSender::new(SuccessMockSender::default());

            // Queue three retries out of key order, then wait until they are due.
            for key in [3, 1, 2] {
                fetcher.add_retry(MockKey(key));
            }
            context.sleep(Duration::from_millis(100)).await;

            // Each fetch sends the earliest queued retry.
            for (index, key) in [3, 1, 2].into_iter().enumerate() {
                fetcher.fetch(&mut sender);
                assert_eq!(fetcher.len_active(), index + 1);
                assert!(fetcher.requests.values().any(|req| req.key == MockKey(key)));
                assert!(!fetcher.pending.contains(&MockKey(key)));
            }
        });
    }

    /// A scan skips a fresh key that is not yet due, as after the clock steps back, and continues
    /// to a due retry.
    #[test]
    fn test_scan_continues_past_future_fresh_key() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            fetcher.reconcile(&[PrivateKey::from_seed(1).public_key()]);
            let mut sender = WrappedSender::new(SuccessMockSender::default());

            // Key 1 is a due retry
            fetcher.add_retry(MockKey(1));
            context.sleep(fetcher.retry_delay).await;

            // Key 0 is fresh and due, so a scan is due, but its only target is not a peer. Key 2
            // is fresh and not yet due. Both come before key 1.
            fetcher.add_targets(MockKey(0), [PrivateKey::from_seed(2).public_key()]);
            fetcher.add_ready(MockKey(0));
            let later = context.current() + fetcher.retry_delay;
            fetcher.add_pending(MockKey(2), false, later);
            assert_eq!(fetcher.get_pending_deadline(), Some(context.current()));

            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 1);
            assert!(!fetcher.pending.contains(&MockKey(1)));
            assert!(fetcher.pending.contains(&MockKey(0)));
            assert!(fetcher.pending.contains(&MockKey(2)));
        });
    }

    #[test]
    fn test_waiter_after_empty() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let public_key = PrivateKey::from_seed(0).public_key();
            let other_public_key = PrivateKey::from_seed(1).public_key();
            let config = Config {
                me: Some(public_key.clone()),
                fetch_timeout: NZDuration!(Duration::from_secs(5)),
                retry_delay: Duration::from_millis(100),
                priority_requests: false,
            };
            let mut fetcher: Fetcher<_, _, MockKey> =
                Fetcher::new(context.child("fetcher"), config);
            fetcher.reconcile(&[public_key, other_public_key]);
            let mut sender = WrappedSender::new(FailMockSender::default());

            // Rejected sends leave the key pending and arm a retry deadline, even if
            // another fetch call immediately tries to send it again.
            fetcher.add_ready(MockKey(1));
            fetcher.fetch(&mut sender);
            fetcher.fetch(&mut sender);

            assert_eq!(fetcher.len_pending(), 1);
            let pending_deadline = fetcher.get_pending_deadline().unwrap();
            assert!(pending_deadline > context.current());

            // Prune key.
            fetcher.retain(|key| *key != MockKey(1));
            assert!(fetcher.get_pending_deadline().is_none());

            // Advance time past previous deadline
            context.sleep(Duration::from_secs(10)).await;

            // Add a new key for retry (should be larger than original waiter wait)
            fetcher.add_retry(MockKey(2));
            let next_deadline = fetcher.get_pending_deadline().unwrap();
            assert_eq!(
                next_deadline,
                context.current() + Duration::from_millis(100)
            );
        });
    }

    #[test]
    fn test_waiter_cleared_on_target_modification() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let public_key = PrivateKey::from_seed(0).public_key();
            let peer1 = PrivateKey::from_seed(1).public_key();
            let blocked_peer = PrivateKey::from_seed(99).public_key();
            let config = Config {
                me: Some(public_key.clone()),
                fetch_timeout: NZDuration!(Duration::from_secs(5)),
                retry_delay: Duration::from_millis(100),
                priority_requests: false,
            };
            let mut fetcher: Fetcher<_, _, MockKey> =
                Fetcher::new(context.child("fetcher"), config);
            fetcher.reconcile(&[public_key, peer1.clone()]);
            let mut sender = WrappedSender::new(FailMockSender::default());

            // Block the peer we'll use as target, so fetch has no eligible participants
            fetcher.set_blocked([blocked_peer.clone()]);

            // Add key with targets pointing only to blocked peer
            fetcher.add_ready(MockKey(1));
            fetcher.add_targets(MockKey(1), [blocked_peer.clone()]);
            fetcher.fetch(&mut sender);

            // No peer is eligible, so the fetcher parks without a deadline
            assert!(matches!(fetcher.waiter, Waiter::Parked));
            assert_eq!(fetcher.get_pending_deadline(), None);

            // Add targets should clear the waiter
            fetcher.add_targets(MockKey(1), [peer1]);
            assert!(matches!(fetcher.waiter, Waiter::Ready));

            // Pending deadline should now be reasonable
            let deadline = fetcher.get_pending_deadline().unwrap();
            assert!(deadline <= context.current() + Duration::from_millis(100));

            // Set waiter again by targeting blocked peer
            fetcher.clear_targets(&MockKey(1));
            fetcher.add_targets(MockKey(1), [blocked_peer]);
            fetcher.fetch(&mut sender);
            assert!(matches!(fetcher.waiter, Waiter::Parked));

            // clear_targets should clear the waiter
            fetcher.clear_targets(&MockKey(1));
            assert!(matches!(fetcher.waiter, Waiter::Ready));
        });
    }

    #[test]
    fn test_add_ready_clears_waiter_for_new_fetch() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let public_key = PrivateKey::from_seed(0).public_key();
            let peer = PrivateKey::from_seed(1).public_key();
            let missing_peer = PrivateKey::from_seed(2).public_key();
            let config = Config {
                me: Some(public_key.clone()),
                fetch_timeout: NZDuration!(Duration::from_secs(5)),
                retry_delay: Duration::from_millis(100),
                priority_requests: false,
            };
            let mut fetcher: Fetcher<_, _, MockKey> =
                Fetcher::new(context.child("fetcher"), config);
            fetcher.reconcile(&[public_key, peer]);
            let mut sender = WrappedSender::new(SuccessMockSender::default());

            // Key 1 cannot find its target and parks the fetcher.
            fetcher.add_targets(MockKey(1), [missing_peer]);
            fetcher.add_ready(MockKey(1));
            fetcher.fetch(&mut sender);
            assert!(matches!(fetcher.waiter, Waiter::Parked));

            // Fresh demand must wake the fetcher and progress while key 1 remains pending.
            fetcher.add_ready(MockKey(2));
            assert_eq!(fetcher.get_pending_deadline(), Some(context.current()));

            fetcher.fetch(&mut sender);
            assert!(fetcher.pending.contains(&MockKey(1)));
            assert!(!fetcher.pending.contains(&MockKey(2)));
            assert_eq!(fetcher.len_active(), 1);
        });
    }

    /// An unavailable key cannot bypass another key's retry delay or prevent the queue
    /// from waking when that retry becomes due.
    #[test]
    fn test_add_retry_clears_waiter_for_retry_deadline() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let (mut fetcher, peer) = create_unservable_fetcher(&context);
            let mut sender = WrappedSender::new(SuccessMockSender::default());

            // Key 2 can be sent even though key 1 has no available target.
            fetcher.add_ready(MockKey(2));
            fetcher.fetch(&mut sender);
            let id = *fetcher.requests.keys().next().unwrap();

            // With only key 1 pending, the queue parks until new demand arrives.
            fetcher.fetch(&mut sender);
            assert!(matches!(fetcher.waiter, Waiter::Parked));

            // A missing response wakes the queue for key 1, but key 2 must still wait
            // for its own retry deadline.
            assert_eq!(fetcher.pop_missing(id, &peer), Some(MockKey(2)));
            let retry_deadline = context.current() + fetcher.retry_delay;
            fetcher.add_retry(MockKey(2));
            assert_eq!(fetcher.get_pending_deadline(), Some(context.current()));
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 0);
            assert!(fetcher.pending.contains(&MockKey(2)));
            assert_eq!(fetcher.get_pending_deadline(), Some(retry_deadline));

            // The scheduled wakeup sends key 2 without a peer update or new demand.
            context.sleep_until(retry_deadline).await;
            fetcher.fetch(&mut sender);
            assert!(fetcher.pending.contains(&MockKey(1)));
            assert!(!fetcher.pending.contains(&MockKey(2)));
            assert_eq!(fetcher.len_active(), 1);
        });
    }

    /// An expired request waits for its retry delay even when another pending key
    /// cannot reach a peer.
    #[test]
    fn test_active_timeout_reenqueue_clears_waiter_for_retry_deadline() {
        fn run(fetch_first: bool) {
            let runner = Runner::default();
            runner.start(move |context| async move {
                let (mut fetcher, _) = create_unservable_fetcher(&context);
                add_test_active(&mut fetcher, 0, MockKey(2));

                if fetch_first {
                    let mut sender = WrappedSender::new(SuccessMockSender::default());
                    fetcher.fetch(&mut sender);
                    assert!(matches!(fetcher.waiter, Waiter::Parked));
                }

                // Expiry requeues key 2 and clears any waiter left by key 1.
                context
                    .sleep_until(fetcher.get_active_deadline().unwrap())
                    .await;
                let key = fetcher.pop_active().expect("active key should exist");
                let retry_deadline = context.current() + fetcher.retry_delay;
                fetcher.add_retry(key);

                // Key 1 is due now, but key 2 cannot be retried until its own deadline.
                let mut sender = WrappedSender::new(SuccessMockSender::default());
                fetcher.fetch(&mut sender);
                assert_eq!(fetcher.len_active(), 0);
                assert!(fetcher.pending.contains(&MockKey(2)));
                assert_eq!(fetcher.get_pending_deadline(), Some(retry_deadline));

                // The retry proceeds at its deadline without an external wakeup.
                context.sleep_until(retry_deadline).await;
                fetcher.fetch(&mut sender);
                assert!(fetcher.pending.contains(&MockKey(1)));
                assert!(!fetcher.pending.contains(&MockKey(2)));
                assert_eq!(fetcher.len_active(), 1);
            });
        }

        run(true);
        run(false);
    }

    /// A due retry's rate limit cannot bypass another retry's delay or hide its
    /// earlier opportunity to send to a different peer.
    #[test]
    fn test_rate_limited_key_preserves_later_retry_deadline() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peers: Vec<_> = (1..=3)
                .map(|seed| PrivateKey::from_seed(seed).public_key())
                .collect();
            fetcher.reconcile(&peers);
            let mut sender = WrappedSender::new(limited::LimitedSender::new(
                SuccessMockSenderInner,
                Quota::per_second(NZU32!(1)),
                context.child("rate_limiter"),
                PeerList::default(),
            ));

            // Key 1 exhausts its target's quota and schedules a retry.
            fetcher.add_targets(MockKey(1), [peers[0].clone()]);
            fetcher.add_ready(MockKey(1));
            let (id, peer) = send_next(&mut fetcher, &mut sender);
            assert_eq!(fetcher.pop_missing(id, &peer), Some(MockKey(1)));
            let first_deadline = context.current() + fetcher.retry_delay;
            fetcher.add_retry(MockKey(1));

            // Key 2 fails later, but gains an additional target with unused quota.
            context.sleep(fetcher.retry_delay / 2).await;
            fetcher.add_targets(MockKey(2), [peers[1].clone()]);
            fetcher.add_ready(MockKey(2));
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 1);
            let id = *fetcher.requests.keys().next().unwrap();
            assert_eq!(fetcher.pop_missing(id, &peers[1]), Some(MockKey(2)));
            let second_deadline = context.current() + fetcher.retry_delay;
            fetcher.add_retry(MockKey(2));
            fetcher.add_targets(MockKey(2), [peers[2].clone()]);

            // Key 1 becomes due first. Its rate limit extends past key 2's deadline,
            // which must remain the next wakeup without sending key 2 early.
            context.sleep_until(first_deadline).await;
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 0);
            assert!(fetcher.pending.contains(&MockKey(2)));
            assert_eq!(fetcher.get_pending_deadline(), Some(second_deadline));

            // Key 2 can use its additional target before key 1's quota recovers.
            context.sleep_until(second_deadline).await;
            fetcher.fetch(&mut sender);
            assert!(fetcher.pending.contains(&MockKey(1)));
            assert!(!fetcher.pending.contains(&MockKey(2)));
            assert_eq!(fetcher.len_active(), 1);
            assert_eq!(fetcher.requests.values().next().unwrap().peer, peers[2]);
        });
    }

    #[test]
    fn test_add_targets_clears_waiter_for_new_target() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let (mut fetcher, peer) = create_unservable_fetcher(&context);
            let mut sender = WrappedSender::new(SuccessMockSender::default());

            fetcher.fetch(&mut sender);
            assert!(matches!(fetcher.waiter, Waiter::Parked));

            fetcher.add_targets(MockKey(1), [peer]);
            assert_eq!(fetcher.get_pending_deadline(), Some(context.current()));

            fetcher.fetch(&mut sender);
            assert!(!fetcher.pending.contains(&MockKey(1)));
            assert_eq!(fetcher.len_active(), 1);
        });
    }

    #[test]
    fn test_clear_targets_clears_waiter_for_fallback() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let (mut fetcher, _) = create_unservable_fetcher(&context);
            let mut sender = WrappedSender::new(SuccessMockSender::default());

            fetcher.fetch(&mut sender);
            assert!(matches!(fetcher.waiter, Waiter::Parked));

            fetcher.clear_targets(&MockKey(1));
            assert_eq!(fetcher.get_pending_deadline(), Some(context.current()));

            fetcher.fetch(&mut sender);
            assert!(!fetcher.pending.contains(&MockKey(1)));
            assert_eq!(fetcher.len_active(), 1);
        });
    }

    /// The retry deadline after a failed submission saturates at the clock ceiling instead of
    /// overflowing. A scan before the ceiling still gets a wake time, and a scan at the ceiling
    /// parks, so the fetcher cannot spin there.
    #[test]
    fn test_failed_submission_delay_saturates_at_clock_ceiling() {
        for (offset, expected) in [
            (Duration::from_nanos(1), Some(SystemTime::limit())),
            (Duration::ZERO, None),
        ] {
            let cfg =
                deterministic::Config::default().with_start_time(SystemTime::limit() - offset);
            Runner::new(cfg).start(|context| async move {
                let mut fetcher = create_test_fetcher(context.child("fetcher"));
                fetcher.retry_delay = Duration::ZERO;
                let peer = PrivateKey::from_seed(1).public_key();
                fetcher.reconcile(slice::from_ref(&peer));
                let mut sender = WrappedSender::new(FailMockSender::default());

                fetcher.add_ready(MockKey(1));
                fetcher.fetch(&mut sender);
                assert_eq!(fetcher.len_pending(), 1);
                assert_eq!(fetcher.get_pending_deadline(), expected);

                // A scan that fails at the ceiling parks the queue. A retry scheduled for the
                // ceiling from an earlier time stays an ordinary due deadline, and an external
                // change wakes a parked queue.
                assert_eq!(matches!(fetcher.waiter, Waiter::Parked), expected.is_none());
                if expected.is_none() {
                    fetcher.add_ready(MockKey(2));
                    assert!(fetcher.get_pending_deadline().is_some());
                }
            });
        }
    }

    /// Accepts sends while the shared flag is set and rejects them otherwise.
    #[derive(Clone)]
    struct Toggle(Arc<AtomicBool>);

    impl UnlimitedSender for Toggle {
        type Name = PublicKey;

        fn send(
            &mut self,
            _recipients: Recipients<Self::Name>,
            _message: impl Into<IoBufs> + Send,
            _priority: bool,
        ) -> Unreliable<Feedback> {
            if self.0.load(Ordering::SeqCst) {
                Unreliable::new(Feedback::Ok)
            } else {
                Unreliable::Rejected
            }
        }
    }

    /// Rejected submissions do not spend quota, so with no retry delay a failed scan waits for the
    /// minimum delay instead of polling at once. An accepted send does spend quota, and the next
    /// request waits for the refill.
    #[test]
    fn test_zero_retry_delay_charges_quota_only_for_accepted_sends() {
        Runner::timed(Duration::from_secs(3)).start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            fetcher.retry_delay = Duration::ZERO;
            let peer = PrivateKey::from_seed(1).public_key();
            fetcher.reconcile(slice::from_ref(&peer));
            let accept = Arc::new(AtomicBool::new(false));
            let mut sender = WrappedSender::new(limited::LimitedSender::new(
                Toggle(accept.clone()),
                Quota::per_second(NZU32!(1)),
                context.child("rate_limiter"),
                PeerList::default(),
            ));
            assert_eq!(fetcher.request_id, None);

            // Each failed scan leaves the key pending and wakes after 1 ms, not at once
            fetcher.add_ready(MockKey(1));
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_pending(), 1);
            assert_eq!(fetcher.len_active(), 0);
            let next_id = fetcher.request_id.unwrap();
            assert_eq!(
                fetcher.get_pending_deadline(),
                Some(context.current() + Duration::from_millis(1))
            );
            context
                .sleep_until(fetcher.get_pending_deadline().unwrap())
                .await;
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.request_id, Some(next_id.wrapping_add(1)));
            assert_eq!(
                fetcher.get_pending_deadline(),
                Some(context.current() + Duration::from_millis(1))
            );

            // The accepted send spends the quota and activates the key.
            context
                .sleep_until(fetcher.get_pending_deadline().unwrap())
                .await;
            accept.store(true, Ordering::SeqCst);
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_pending(), 0);
            assert_eq!(fetcher.len_active(), 1);

            // The next request finds the quota exhausted and waits for the refill.
            let sent_id = fetcher.request_id;
            fetcher.add_ready(MockKey(2));
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.request_id, sent_id);
            assert_eq!(
                fetcher.get_pending_deadline(),
                Some(context.current() + Duration::from_secs(1))
            );
        });
    }

    /// A pass with a failed submission and a rate-limited peer wakes at the earlier of the retry
    /// and the refill. If the refill comes first, the pass at the wake sends the key to the
    /// refilled peer.
    #[test]
    fn test_failed_scan_wakes_at_earlier_of_retry_and_refill() {
        for (retry_delay, wake) in [
            (Duration::from_millis(100), Duration::from_millis(100)),
            (Duration::ZERO, Duration::from_millis(1)),
            (Duration::from_micros(1), Duration::from_millis(1)),
            (Duration::from_secs(2), Duration::from_secs(1)),
        ] {
            Runner::default().start(|context| async move {
                let mut fetcher = create_test_fetcher(context.child("fetcher"));
                fetcher.retry_delay = retry_delay;
                let limited_peer = PrivateKey::from_seed(1).public_key();
                let rejecting_peer = PrivateKey::from_seed(2).public_key();
                fetcher.reconcile(&[limited_peer.clone(), rejecting_peer.clone()]);
                let state = Arc::new(RwLock::new(SendState {
                    ready: [limited_peer.clone()].into_iter().collect(),
                    ..Default::default()
                }));
                let mut sender = WrappedSender::new(limited::LimitedSender::new(
                    RecordingSender(state),
                    Quota::per_second(NZU32!(1)),
                    context.child("rate_limiter"),
                    PeerList::default(),
                ));

                // Spend the first peer's token, leaving the second peer available.
                fetcher.add_targets(MockKey(99), [limited_peer.clone()]);
                fetcher.add_ready(MockKey(99));
                let (id, peer) = send_next(&mut fetcher, &mut sender);
                assert_eq!(fetcher.pop_missing(id, &peer), Some(MockKey(99)));

                // Neither candidate can complete this pass: one is rate-limited and the other
                // rejects submission. The retry should use the earlier of the two deadlines.
                fetcher.add_targets(MockKey(1), [limited_peer.clone(), rejecting_peer]);
                fetcher.add_ready(MockKey(1));
                fetcher.fetch(&mut sender);
                let deadline = context.current() + wake;
                assert_eq!(fetcher.get_pending_deadline(), Some(deadline));

                // The key is due at the refill, so the refilled peer accepts it.
                if wake < retry_delay {
                    context.sleep_until(deadline).await;
                    fetcher.fetch(&mut sender);
                    assert_eq!(fetcher.len_pending(), 0);
                    let req = fetcher.requests.values().next().unwrap();
                    assert_eq!((&req.key, &req.peer), (&MockKey(1), &limited_peer));
                }
            });
        }
    }

    /// A key without targets may use any peer of the latest tracked set. Targets restrict
    /// selection to their intersection with that set.
    #[test]
    fn test_eligible_peers_follow_latest_set_and_targets() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context);
            let me = PrivateKey::from_seed(0).public_key();
            let primary = PrivateKey::from_seed(1).public_key();
            let secondary = PrivateKey::from_seed(2).public_key();
            let other = PrivateKey::from_seed(3).public_key();
            let untracked = PrivateKey::from_seed(4).public_key();
            fetcher.reconcile(&[me, primary.clone(), secondary.clone(), other.clone()]);

            // Without targets, every peer of the latest set except self is eligible.
            let mut eligible = fetcher.get_eligible_peers(&MockKey(1));
            eligible.sort();
            let mut expected = vec![primary.clone(), secondary.clone(), other];
            expected.sort();
            assert_eq!(eligible, expected);

            // Targets restrict eligibility to themselves, and the untracked target is skipped.
            fetcher.add_targets(MockKey(1), [primary.clone(), secondary.clone(), untracked]);
            let eligible = fetcher.get_eligible_peers(&MockKey(1));
            assert_eq!(eligible.len(), 2);
            assert!(eligible.contains(&primary));
            assert!(eligible.contains(&secondary));

            // A single target is the only eligible peer.
            fetcher.add_targets(MockKey(2), [secondary.clone()]);
            assert_eq!(fetcher.get_eligible_peers(&MockKey(2)), vec![secondary]);
        });
    }

    #[test]
    fn test_add_targets() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();
            let peer3 = PrivateKey::from_seed(3).public_key();

            // Initially no targets
            assert!(fetcher.targets.is_empty());

            // Add targets for a key
            fetcher.add_targets(MockKey(1), [peer1.clone()]);
            assert_eq!(fetcher.targets.len(), 1);
            assert!(fetcher.targets.get(&MockKey(1)).unwrap().contains(&peer1));

            // Add more targets for the same key (accumulates)
            fetcher.add_targets(MockKey(1), [peer2.clone()]);
            assert_eq!(fetcher.targets.len(), 1);
            let targets = fetcher.targets.get(&MockKey(1)).unwrap();
            assert_eq!(targets.len(), 2);
            assert!(targets.contains(&peer1));
            assert!(targets.contains(&peer2));

            // Add target for a different key
            fetcher.add_targets(MockKey(2), [peer1.clone()]);
            assert_eq!(fetcher.targets.len(), 2);
            assert!(fetcher.targets.get(&MockKey(2)).unwrap().contains(&peer1));

            // Adding duplicate target is idempotent
            fetcher.add_targets(MockKey(1), [peer1.clone()]);
            assert_eq!(fetcher.targets.get(&MockKey(1)).unwrap().len(), 2);

            // Add more to reach three targets
            fetcher.add_targets(MockKey(1), [peer3.clone()]);
            assert_eq!(fetcher.targets.get(&MockKey(1)).unwrap().len(), 3);
            assert!(fetcher.targets.get(&MockKey(1)).unwrap().contains(&peer3));

            // clear_targets() removes all targets for a key
            fetcher.clear_targets(&MockKey(1));
            assert!(!fetcher.targets.contains_key(&MockKey(1)));

            // Add targets on non-existent key creates new entry
            fetcher.add_targets(MockKey(3), [peer1.clone()]);
            assert!(fetcher.targets.get(&MockKey(3)).unwrap().contains(&peer1));
        });
    }

    #[test]
    fn test_targets_cleanup() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();

            // retain() clears targets for pruned keys.
            fetcher.add_targets(MockKey(1), [peer1.clone()]);
            fetcher.add_targets(MockKey(2), [peer1.clone()]);
            fetcher.add_retry(MockKey(1));
            fetcher.add_retry(MockKey(2));
            assert_eq!(fetcher.targets.len(), 2);

            fetcher.retain(|key| *key != MockKey(1));
            assert!(!fetcher.targets.contains_key(&MockKey(1)));
            assert!(fetcher.targets.contains_key(&MockKey(2)));

            fetcher.retain(|key| *key != MockKey(2));
            assert!(fetcher.targets.is_empty());

            // Retaining nothing clears all targets.
            fetcher.add_targets(MockKey(1), [peer1.clone(), peer2.clone()]);
            fetcher.add_targets(MockKey(2), [peer1.clone()]);
            fetcher.add_targets(MockKey(3), [peer2]);
            assert_eq!(fetcher.targets.len(), 3);

            fetcher.retain(|_| false);
            assert!(fetcher.targets.is_empty());

            // retain() filters targets
            fetcher.add_targets(MockKey(1), [peer1.clone()]);
            fetcher.add_targets(MockKey(2), [peer1.clone()]);
            fetcher.add_targets(MockKey(10), [peer1.clone()]);
            fetcher.add_targets(MockKey(20), [peer1]);
            assert_eq!(fetcher.targets.len(), 4);

            fetcher.retain(|key| key.0 <= 5);
            assert_eq!(fetcher.targets.len(), 2);
            assert!(fetcher.targets.contains_key(&MockKey(1)));
            assert!(fetcher.targets.contains_key(&MockKey(2)));
            assert!(!fetcher.targets.contains_key(&MockKey(10)));
            assert!(!fetcher.targets.contains_key(&MockKey(20)));
        });
    }

    #[test]
    fn test_blocked_peers_keep_targets_until_unblocked() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let public_key = PrivateKey::from_seed(0).public_key();
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();
            fetcher.reconcile(&[public_key, peer1.clone(), peer2.clone()]);
            fetcher.add_targets(MockKey(1), [peer1.clone()]);
            fetcher.add_targets(MockKey(2), [peer1.clone(), peer2.clone()]);

            // A blocked peer keeps its place in every target set but is not eligible.
            fetcher.set_blocked([peer1.clone()]);
            assert!(fetcher.targets.get(&MockKey(1)).unwrap().contains(&peer1));
            assert!(fetcher.get_eligible_peers(&MockKey(1)).is_empty());
            assert_eq!(fetcher.get_eligible_peers(&MockKey(2)), vec![peer2]);

            // Lifting the block makes the peer eligible again and wakes the fetcher.
            fetcher.waiter = Waiter::Until(context.current());
            fetcher.set_blocked([]);
            assert!(matches!(fetcher.waiter, Waiter::Ready));
            assert_eq!(fetcher.get_eligible_peers(&MockKey(1)), vec![peer1]);
        });
    }

    #[test]
    fn test_target_behavior_on_send_failure() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let public_key = PrivateKey::from_seed(0).public_key();
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();
            let peer3 = PrivateKey::from_seed(3).public_key();
            fetcher.reconcile(&[public_key, peer1.clone(), peer2.clone(), peer3]);
            let mut sender = WrappedSender::new(FailMockSender::default());

            // Synchronous send failures leave the key pending with both targets intact.
            fetcher.add_targets(MockKey(2), [peer1, peer2]);
            fetcher.add_ready(MockKey(2));
            assert_eq!(fetcher.targets.get(&MockKey(2)).unwrap().len(), 2);
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.targets.get(&MockKey(2)).unwrap().len(), 2);
            assert!(fetcher.pending.contains(&MockKey(2)));
        });
    }

    #[test]
    fn test_target_retention_on_pop() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let public_key = PrivateKey::from_seed(0).public_key();
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();
            fetcher.reconcile(&[public_key, peer1.clone(), peer2.clone()]);
            let mut sender = WrappedSender::new(SuccessMockSender::default());

            // The timeout path keeps both targets for later retries.
            fetcher.add_targets(MockKey(1), [peer1.clone(), peer2.clone()]);
            fetcher.add_ready(MockKey(1));
            assert_eq!(fetcher.targets.get(&MockKey(1)).unwrap().len(), 2);
            fetcher.fetch(&mut sender);
            context.sleep(Duration::from_millis(200)).await;
            assert_eq!(fetcher.pop_active(), Some(MockKey(1)));
            assert_eq!(fetcher.targets.get(&MockKey(1)).unwrap().len(), 2);
            fetcher.targets.clear();

            // A no-data response also leaves the target restriction in place.
            fetcher.add_targets(MockKey(2), [peer1.clone()]);
            fetcher.add_ready(MockKey(2));
            fetcher.fetch(&mut sender);
            let id = *fetcher.active.iter().next().unwrap().0;
            assert_eq!(fetcher.pop_missing(id, &peer1), Some(MockKey(2)));
            assert!(fetcher.targets.get(&MockKey(2)).unwrap().contains(&peer1));
            fetcher.targets.clear();

            // Receiving data keeps targets until the caller retires the logical fetch.
            fetcher.add_targets(MockKey(3), [peer1.clone()]);
            fetcher.add_ready(MockKey(3));
            fetcher.fetch(&mut sender);
            let id = *fetcher.active.iter().next().unwrap().0;
            assert_eq!(
                fetcher.pop_response(id, &peer1).map(|(key, _)| key),
                Some(MockKey(3))
            );
            assert!(fetcher.targets.get(&MockKey(3)).unwrap().contains(&peer1));
        });
    }

    #[test]
    fn test_no_fallback_when_targets_unavailable() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let public_key = PrivateKey::from_seed(0).public_key();
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();
            let peer3 = PrivateKey::from_seed(3).public_key();

            // Add only peer1 and peer2 to the peer set (peer3 is not in the peer set)
            fetcher.reconcile(&[public_key, peer1, peer2]);

            // Target peer3 while it is outside the current peer set.
            fetcher.add_targets(MockKey(1), [peer3]);
            assert!(fetcher.targets.contains_key(&MockKey(1)));

            // Add key to pending
            fetcher.add_ready(MockKey(1));

            // Fetch should wait for targets and not fall back to any peer
            let mut sender = WrappedSender::new(SuccessMockSender::default());
            fetcher.fetch(&mut sender);

            // Targets should still exist (no fallback cleared them)
            assert!(fetcher.targets.contains_key(&MockKey(1)));

            // Key should still be in pending state (no fallback to available peers)
            assert_eq!(fetcher.len_pending(), 1);
            assert_eq!(fetcher.len_active(), 0);

            // No peer is eligible, so the fetcher parks without a deadline
            assert!(matches!(fetcher.waiter, Waiter::Parked));
            assert_eq!(fetcher.get_pending_deadline(), None);
        });
    }

    #[test]
    fn test_clear_targets() {
        let runner = Runner::default();
        runner.start(|context| async {
            let mut fetcher = create_test_fetcher(context);
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();

            // Add targets
            fetcher.add_targets(MockKey(1), [peer1.clone(), peer2]);
            fetcher.add_targets(MockKey(2), [peer1]);
            assert_eq!(fetcher.targets.len(), 2);

            // clear_targets() removes the targets entry entirely
            fetcher.clear_targets(&MockKey(1));
            assert!(!fetcher.targets.contains_key(&MockKey(1)));
            assert!(fetcher.targets.contains_key(&MockKey(2)));

            // clear_targets() on non-existent key is a no-op
            fetcher.clear_targets(&MockKey(99));
            assert_eq!(fetcher.targets.len(), 1);

            // clear_targets() remaining key
            fetcher.clear_targets(&MockKey(2));
            assert!(fetcher.targets.is_empty());
        });
    }

    /// Fresh requests queued at one instant behind a rate-limited peer are sent in arrival order.
    #[test]
    fn test_rate_limited_pending_preserves_arrival_order() {
        let runner = Runner::default();
        runner.start(|context| async move {
            // One peer accepts one request per second.
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peer = PrivateKey::from_seed(1).public_key();
            fetcher.reconcile(&[peer]);
            let mut sender = WrappedSender::new(limited::LimitedSender::new(
                SuccessMockSenderInner,
                Quota::per_second(NZU32!(1)),
                context.child("rate_limiter"),
                PeerList::default(),
            ));

            // Exhaust the peer's token before queuing requests at the same instant.
            fetcher.add_ready(MockKey(99));
            fetcher.fetch(&mut sender);
            assert!(fetcher.requests.values().any(|req| req.key == MockKey(99)));
            for key in [3, 1, 2] {
                fetcher.add_ready(MockKey(key));
                fetcher.fetch(&mut sender);
                assert_eq!(fetcher.len_active(), 1);
            }
            assert_eq!(fetcher.len_pending(), 3);
            assert_eq!(
                fetcher.get_pending_deadline(),
                Some(context.current() + Duration::from_secs(1))
            );

            // Nothing is sent before the peer's next token.
            context.sleep(Duration::from_millis(999)).await;
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 1);
            assert_eq!(fetcher.len_pending(), 3);

            // The next token sends the earliest queued key and keeps the others pending.
            context.sleep(Duration::from_millis(1)).await;
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 2);
            assert_eq!(fetcher.len_pending(), 2);
            assert!(fetcher.requests.values().any(|req| req.key == MockKey(3)));
            assert!(fetcher.pending.contains(&MockKey(1)));
            assert!(fetcher.pending.contains(&MockKey(2)));
        });
    }

    #[test]
    fn test_skips_keys_with_rate_limited_targets() {
        let runner = Runner::default();
        runner.start(|context| async move {
            let public_key = PrivateKey::from_seed(0).public_key();
            let peer1 = PrivateKey::from_seed(1).public_key();
            let peer2 = PrivateKey::from_seed(2).public_key();
            let config = Config {
                me: Some(public_key.clone()),
                fetch_timeout: NZDuration!(Duration::from_secs(5)),
                retry_delay: Duration::from_millis(100),
                priority_requests: false,
            };
            let mut fetcher: Fetcher<_, _, MockKey> =
                Fetcher::new(context.child("fetcher"), config);
            fetcher.reconcile(&[public_key, peer1.clone(), peer2.clone()]);
            let quota = Quota::per_second(NZU32!(1));
            let mut sender = WrappedSender::new(limited::LimitedSender::new(
                SuccessMockSenderInner,
                quota,
                context.child("rate_limiter"),
                PeerList::default(),
            ));

            // Add three keys with different targets:
            // - MockKey(1) targeted to peer1
            // - MockKey(2) targeted to peer1 (same peer, will be rate-limited after first)
            // - MockKey(3) targeted to peer2
            fetcher.add_targets(MockKey(1), [peer1.clone()]);
            fetcher.add_targets(MockKey(2), [peer1.clone()]);
            fetcher.add_targets(MockKey(3), [peer2.clone()]);
            fetcher.add_ready(MockKey(1));
            context.sleep(Duration::from_millis(1)).await;
            fetcher.add_ready(MockKey(2));
            context.sleep(Duration::from_millis(1)).await;
            fetcher.add_ready(MockKey(3));

            // First fetch: should pick MockKey(1) targeting peer1
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 1);
            assert_eq!(fetcher.len_pending(), 2);
            assert!(!fetcher.pending.contains(&MockKey(1))); // MockKey(1) was fetched

            // Second fetch: MockKey(2) is blocked (peer1 rate-limited), should skip to MockKey(3)
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 2);
            assert_eq!(fetcher.len_pending(), 1);
            assert!(fetcher.pending.contains(&MockKey(2))); // MockKey(2) is still pending
            assert!(!fetcher.pending.contains(&MockKey(3))); // MockKey(3) was fetched

            // Third fetch: only MockKey(2) remains, but peer1 is still rate-limited
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 2); // No change
            assert_eq!(fetcher.len_pending(), 1); // MockKey(2) still pending
            assert_eq!(
                fetcher.get_pending_deadline(),
                Some(context.current() + Duration::from_secs(1))
            );

            // Wait for rate limit to reset
            context.sleep(Duration::from_secs(1)).await;

            // Now MockKey(2) can be fetched
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 3);
            assert_eq!(fetcher.len_pending(), 0);
        });
    }

    #[test]
    fn test_selection_weighted_by_service() {
        Runner::default().start(|context| async {
            let mut fetcher = create_test_fetcher(context);
            let local = PrivateKey::from_seed(0).public_key();
            let fast = PrivateKey::from_seed(1).public_key();
            let slow = PrivateKey::from_seed(2).public_key();
            let medium = PrivateKey::from_seed(3).public_key();
            fetcher.reconcile(&[local, fast.clone(), slow.clone(), medium.clone()]);

            // Equal payload sizes isolate response latency as the source of each weight.
            fetcher.record_response(&fast, Duration::from_millis(10), 1024);
            fetcher.record_response(&slow, Duration::from_millis(500), 1024);
            fetcher.record_response(&medium, Duration::from_millis(200), 1024);

            // Enumerating the candidates must visit every eligible peer exactly once.
            let mut peers = fetcher.get_eligible_peers(&MockKey(1));
            peers.sort();
            let mut expected = vec![fast.clone(), slow.clone(), medium.clone()];
            expected.sort();
            assert_eq!(peers, expected);

            // Faster responses earn more first choices, while every peer stays reachable.
            let picks = first_picks(&mut fetcher, &MockKey(1));
            assert!(picks[&fast] > DRAWS * 8 / 10, "{picks:?}");
            assert!(picks[&medium] > picks[&slow], "{picks:?}");
            assert!(picks[&slow] > 0, "{picks:?}");
        });
    }

    #[test]
    fn test_selection_uniform_without_scores() {
        Runner::default().start(|context| async {
            let mut fetcher = create_test_fetcher(context);
            let peers: Vec<_> = (1..=3)
                .map(|seed| PrivateKey::from_seed(seed).public_key())
                .collect();
            fetcher.reconcile(&peers);

            // Peers without observations receive equal positive weights, so their
            // first-choice counts should be roughly even.
            let picks = first_picks(&mut fetcher, &MockKey(1));
            for peer in &peers {
                let count = picks[peer];
                assert!((DRAWS / 4..DRAWS * 5 / 12).contains(&count), "{picks:?}");
            }
        });
    }

    /// Weighted and uniform draws are equally likely after four unresolved attempts. Further
    /// retries approach uniform sampling without widening target or block restrictions.
    #[test]
    fn test_retries_flatten_sampling() {
        for targeted in [false, true] {
            Runner::seeded(0).start(|context| async move {
                let mut fetcher = create_test_fetcher(context);
                let peers: Vec<_> = (0..7)
                    .map(|seed| PrivateKey::from_seed(seed).public_key())
                    .collect();
                fetcher.reconcile(&peers[..6]);
                fetcher.set_blocked([peers[5].clone()]);
                let key = MockKey(1);

                // Leave the same three peers eligible in the target or shared pool. The target
                // set also contains a blocked peer and a peer outside the current roster.
                if targeted {
                    fetcher.add_targets(key.clone(), [1, 2, 3, 5, 6].map(|i| peers[i].clone()));
                } else {
                    fetcher.set_blocked([peers[4].clone(), peers[5].clone()]);
                }

                // Give one eligible peer a large advantage and an ineligible peer an
                // even higher score, so filtering and flattening are both observable.
                fetcher.record_response(&peers[1], Duration::from_millis(1), 1024);
                fetcher.record_response(&peers[2], Duration::from_millis(100), 1024);
                fetcher.record_response(&peers[3], Duration::from_millis(100), 1024);
                fetcher.record_response(&peers[4], Duration::from_nanos(1), 1024);
                let weighted = peer_weight(&fetcher, &peers[1]) as f64
                    / (1..=3)
                        .map(|i| peer_weight(&fetcher, &peers[i]))
                        .sum::<u64>() as f64;

                // Check the early weighted bias, the even split at four retries, and the
                // nearly uniform distribution at the largest retry count.
                let mut previous = DRAWS + 1;
                for (retries, weighted_share) in [(0, 1.0), (1, 0.8), (4, 0.5), (u32::MAX, 0.0)] {
                    fetcher.retries.insert(key.clone(), retries);
                    let picks = first_picks(&mut fetcher, &key);
                    assert_eq!(picks.len(), 3, "{picks:?}");
                    for peer in &peers[1..=3] {
                        assert!(picks.contains_key(peer), "{picks:?}");
                    }
                    let expected =
                        DRAWS as f64 * (weighted_share * weighted + (1.0 - weighted_share) / 3.0);
                    let count = picks[&peers[1]];
                    assert!(
                        (count as f64 - expected).abs() < DRAWS as f64 / 12.0,
                        "retries={retries} count={count} expected={expected}"
                    );
                    assert!(count < previous, "retries={retries}: {picks:?}");
                    previous = count;
                    assert_cached_weights(&fetcher);
                }
            });
        }
    }

    /// A completed attempt leaves its peer eligible for the next request, whether it timed out,
    /// reported missing data, or only partially resolved the fetch.
    #[test]
    fn test_retry_revisits_peers_after_each_outcome() {
        for targeted in [false, true] {
            for outcome in ["timeout", "missing", "partial"] {
                Runner::seeded(0).start(|context| async move {
                    let mut fetcher = create_test_fetcher(context.child("fetcher"));
                    let peers: Vec<_> = (1..=3)
                        .map(|seed| PrivateKey::from_seed(seed).public_key())
                        .collect();
                    fetcher.reconcile(&peers);
                    let key = MockKey(1);
                    let eligible = if targeted { &peers[..2] } else { &peers[..] };
                    if targeted {
                        fetcher.add_targets(key.clone(), eligible.iter().cloned());
                    }

                    // A dominant score makes the first peer the expected initial choice.
                    fetcher.record_response(&peers[0], Duration::from_nanos(1), 1024);
                    fetcher.add_ready(key.clone());
                    let mut sender = WrappedSender::new(SuccessMockSender::default());
                    let (id, peer) = send_next(&mut fetcher, &mut sender);
                    assert_eq!(peer, peers[0]);

                    // Exercise each way an attempt can leave the key unresolved. Retrying
                    // must preserve the serving peer's eligibility in every case.
                    match outcome {
                        "timeout" => {
                            context
                                .sleep_until(fetcher.get_active_deadline().unwrap())
                                .await;
                            assert_eq!(fetcher.pop_active(), Some(key.clone()));
                        }
                        "missing" => assert_eq!(fetcher.pop_missing(id, &peer), Some(key.clone())),
                        "partial" => {
                            let (_, elapsed) = fetcher.pop_response(id, &peer).unwrap();
                            fetcher.record_response(&peer, elapsed, 1024);
                        }
                        _ => unreachable!(),
                    }
                    fetcher.add_retry(key.clone());
                    assert_eq!(fetcher.retries[&key], 1);

                    // Every eligible peer, including the one just tried, remains available.
                    let candidates: AHashSet<_> =
                        fetcher.get_eligible_peers(&key).into_iter().collect();
                    assert_eq!(candidates, eligible.iter().cloned().collect());
                    assert!(first_picks(&mut fetcher, &key).contains_key(&peer));
                    assert_cached_weights(&fetcher);
                });
            }
        }
    }

    #[test]
    fn test_single_silent_target_is_retried() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let target = PrivateKey::from_seed(1).public_key();
            let other = PrivateKey::from_seed(2).public_key();

            // An eligible non-target exposes any accidental widening after a timeout.
            fetcher.reconcile(&[target.clone(), other]);
            fetcher.add_targets(MockKey(1), [target.clone()]);
            let mut sender = WrappedSender::new(SuccessMockSender::default());
            fetcher.add_ready(MockKey(1));

            // Each timeout must lead back to the sole target, with no fallback peer.
            for _ in 0..3 {
                context
                    .sleep_until(fetcher.get_pending_deadline().unwrap())
                    .await;
                let (_, peer) = send_next(&mut fetcher, &mut sender);
                assert_eq!(peer, target);
                context
                    .sleep_until(fetcher.get_active_deadline().unwrap())
                    .await;
                assert_eq!(fetcher.pop_active(), Some(MockKey(1)));
                fetcher.add_retry(MockKey(1));
            }
        });
    }

    /// Retry counts survive target and roster changes, and end with the logical fetch.
    #[test]
    fn test_retry_history_lifecycle() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peers: Vec<_> = (1..=2)
                .map(|seed| PrivateKey::from_seed(seed).public_key())
                .collect();
            fetcher.reconcile(&peers);
            let mut sender = WrappedSender::new(SuccessMockSender::default());

            // A missing-data reply from the first target gives the key a retry count of one.
            let key = MockKey(1);
            fetcher.add_targets(key.clone(), [peers[0].clone()]);
            fetcher.add_ready(key.clone());
            let (id, peer) = send_next(&mut fetcher, &mut sender);
            assert_eq!(fetcher.pop_missing(id, &peer), Some(key.clone()));
            fetcher.add_retry(key.clone());
            assert_eq!(fetcher.retries[&key], 1);

            // Changing the target and removing the old peer preserve that history.
            fetcher.clear_targets(&key);
            fetcher.add_targets(key.clone(), [peers[1].clone()]);
            fetcher.reconcile(&peers[1..]);
            assert_eq!(fetcher.retries[&key], 1);
            context
                .sleep_until(fetcher.get_pending_deadline().unwrap())
                .await;
            let (id, peer) = send_next(&mut fetcher, &mut sender);
            assert!(fetcher.pop_response(id, &peer).is_some());
            fetcher.clear(&key);
            assert!(!fetcher.targets.contains_key(&key));
            assert!(!fetcher.retries.contains_key(&key));

            // Reusing a completed key starts fresh and accumulates its own retry count.
            fetcher.add_ready(key.clone());
            assert!(!fetcher.retries.contains_key(&key));
            send_next(&mut fetcher, &mut sender);
            context
                .sleep_until(fetcher.get_active_deadline().unwrap())
                .await;
            assert_eq!(fetcher.pop_active(), Some(key.clone()));
            fetcher.add_retry(key.clone());
            assert_eq!(fetcher.retries[&key], 1);

            // Saturating the counter must leave the key retryable and independently prunable.
            fetcher.retries.insert(key.clone(), u32::MAX);
            assert!(fetcher.pending.remove(&key));
            fetcher.add_retry(key.clone());
            assert_eq!(fetcher.retries[&key], u32::MAX);
            fetcher.add_retry(MockKey(2));
            fetcher.retain(|key| *key == MockKey(2));
            assert!(!fetcher.retries.contains_key(&key));
            assert_eq!(fetcher.retries[&MockKey(2)], 1);
        });
    }

    /// Asserts that cached weights match every participant's current score and eligibility,
    /// so a completed selection cannot leave a temporary exclusion behind.
    fn assert_cached_weights(fetcher: &Fetcher<Context, PublicKey, MockKey>) {
        let mut total = 0;
        for (index, (peer, score)) in fetcher.participants.peers.iter().enumerate() {
            let expected = if fetcher.me.as_ref() == Some(peer) || fetcher.blocked.contains(peer) {
                0
            } else {
                score.weight()
            };
            assert_eq!(fetcher.participants.weights.weight(index), expected);
            total += u128::from(expected);
        }
        assert_eq!(fetcher.participants.weights.total(), total);
    }

    /// Score updates and block changes keep cached weights in step with peer eligibility.
    #[test]
    fn test_cached_weights_follow_scores_and_blocks() {
        Runner::seeded(0).start(|context| async move {
            let mut fetcher = create_test_fetcher(context);
            let peers: Vec<_> = (0..4)
                .map(|seed| PrivateKey::from_seed(seed).public_key())
                .collect();

            // An unordered roster with a duplicate exercises normalization before indexing.
            fetcher.reconcile(&[
                peers[3].clone(),
                peers[1].clone(),
                peers[0].clone(),
                peers[2].clone(),
                peers[1].clone(),
            ]);
            assert_eq!(fetcher.participants.peers.len(), 4);

            // Update every score while keeping the local node excluded. Retain the
            // allocation address to check that later operations reuse the same roster.
            for peer in &peers {
                fetcher.record_response(peer, Duration::from_millis(10), 1024);
            }
            assert_cached_weights(&fetcher);
            let roster = fetcher.participants.peers.as_ptr();

            // A completed selection restores every weight before later observations update it.
            let peer = fetcher.get_eligible_peers(&MockKey(1))[0].clone();
            assert_cached_weights(&fetcher);
            let index = fetcher.participants.index(&peer).unwrap();
            let before = peer_weight(&fetcher, &peer);
            fetcher.update_performance(&peer, fetcher.fetch_timeout.get(), 0);
            assert!(fetcher.participants.weights.weight(index) < before);
            assert_cached_weights(&fetcher);

            // Successful service cannot revive a peer excluded by network policy.
            fetcher.set_blocked(peers.clone());
            fetcher.record_response(&peer, Duration::ZERO, 1024);
            assert!(fetcher.candidates(&MockKey(2)).is_none());
            assert_cached_weights(&fetcher);

            // Removing blocks restores current weights while the local node stays excluded.
            fetcher.set_blocked([peers[2].clone()]);
            assert_cached_weights(&fetcher);
            fetcher.set_blocked([]);
            assert_cached_weights(&fetcher);
            assert_eq!(fetcher.participants.peers.as_ptr(), roster);

            // Completed requests release temporary exclusions and reuse the roster for
            // subsequent keys.
            let mut sender = WrappedSender::new(SuccessMockSender::default());
            for key in 3..8 {
                fetcher.add_ready(MockKey(key));
                let (id, peer) = send_next(&mut fetcher, &mut sender);
                assert!(fetcher.pop_response(id, &peer).is_some());
                fetcher.clear(&MockKey(key));
                assert_cached_weights(&fetcher);
                assert_eq!(fetcher.participants.peers.as_ptr(), roster);
            }
        });
    }

    /// Targets outside the current roster remain recorded but cannot become candidates.
    #[test]
    fn test_cached_targets_use_only_current_members() {
        Runner::seeded(0).start(|context| async move {
            let mut fetcher = create_test_fetcher(context);
            let peers: Vec<_> = (0..32)
                .map(|seed| PrivateKey::from_seed(seed).public_key())
                .collect();
            fetcher.reconcile(&peers);

            // A single target exercises binary search in the larger roster.
            let target = peers[1].clone();
            fetcher.add_targets(MockKey(1), [target.clone()]);
            assert_eq!(
                fetcher.get_eligible_peers(&MockKey(1)),
                vec![target.clone()]
            );

            // A target set larger than the roster exercises the scan path. The extra
            // identities must not become candidates.
            fetcher.add_targets(
                MockKey(1),
                (32..160).map(|seed| PrivateKey::from_seed(seed).public_key()),
            );
            assert_eq!(
                fetcher.get_eligible_peers(&MockKey(1)),
                vec![target.clone()]
            );
            assert_cached_weights(&fetcher);

            // An issued request can complete after its peer leaves the roster. Attributing
            // that response must leave the surviving peer's score unchanged.
            fetcher.record_response(&peers[2], Duration::from_millis(10), 1024);
            let surviving_weight = peer_weight(&fetcher, &peers[2]);
            let mut sender = WrappedSender::new(SuccessMockSender::default());
            fetcher.add_ready(MockKey(1));
            let (id, peer) = send_next(&mut fetcher, &mut sender);
            fetcher.reconcile(&[peers[2].clone()]);
            assert!(fetcher.pop_response(id, &peer).is_some());
            fetcher.record_response(&peer, Duration::from_nanos(1), 1024);
            assert_eq!(peer_weight(&fetcher, &peers[2]), surviving_weight);
            assert!(fetcher.get_eligible_peers(&MockKey(1)).is_empty());
            assert_cached_weights(&fetcher);

            // The target restriction survives departure. Retained peers keep their throughput
            // history. A rejoining target starts without observations.
            fetcher.reconcile(&[target.clone(), peers[2].clone()]);
            assert_eq!(peer_weight(&fetcher, &target), Score::default().weight());
            assert!(fetcher.targets[&MockKey(1)].contains(&target));
            assert_eq!(fetcher.get_eligible_peers(&MockKey(1)), vec![target]);
            assert_cached_weights(&fetcher);
        });
    }

    /// Selection depends on blocked and target set membership, not their insertion order.
    #[test]
    fn test_cached_selection_is_independent_of_set_insertion_order() {
        /// Replays the same requests with either insertion order for the peer sets.
        fn run(reverse: bool) -> Vec<PublicKey> {
            Runner::seeded(9).start(|context| async move {
                let mut fetcher = create_test_fetcher(context.child("fetcher"));
                let peers: Vec<_> = (0..12)
                    .map(|seed| PrivateKey::from_seed(seed).public_key())
                    .collect();
                fetcher.reconcile(&peers);
                for (index, peer) in peers.iter().enumerate() {
                    fetcher.record_response(peer, Duration::from_millis(index as u64 + 1), 1024);
                }

                // Vary only insertion order. Membership, scores, and the RNG seed stay fixed.
                let mut blocked = vec![peers[10].clone(), peers[11].clone()];
                let mut targets = vec![peers[1].clone(), peers[2].clone()];
                if reverse {
                    blocked.reverse();
                    targets.reverse();
                }
                fetcher.set_blocked(blocked);
                fetcher.add_targets(MockKey(1), targets);

                // Follow targeted retries, then widen to the shared index while preserving
                // the retry count. Both selection paths must remain reproducible.
                fetcher.add_ready(MockKey(1));
                let mut sender = WrappedSender::new(SuccessMockSender::default());
                let mut selected = Vec::new();
                for round in 0..10 {
                    if round == 4 {
                        fetcher.clear_targets(&MockKey(1));
                    }
                    context
                        .sleep_until(fetcher.get_pending_deadline().unwrap())
                        .await;
                    let (id, peer) = send_next(&mut fetcher, &mut sender);
                    assert_eq!(fetcher.pop_missing(id, &peer), Some(MockKey(1)));
                    fetcher.add_retry(MockKey(1));
                    selected.push(peer);
                    assert_cached_weights(&fetcher);
                }
                selected
            })
        }

        // The same random input must yield the same peers for both construction orders.
        assert_eq!(run(false), run(true));
    }

    /// A retry can reuse an available peer while another eligible peer is rate-limited,
    /// without charging the rate limit as a failed request.
    #[test]
    fn test_retry_reuses_available_peer_while_another_is_rate_limited() {
        // Exercise the target and shared pools under the same rate limits. Each seed fixes
        // whether the rate-limited peer is drawn before the available one.
        for (seed, targeted) in (0..8).flat_map(|seed| [(seed, false), (seed, true)]) {
            Runner::seeded(seed).start(|context| async move {
                let mut fetcher = create_test_fetcher(context.child("fetcher"));
                let a = PrivateKey::from_seed(1).public_key();
                let b = PrivateKey::from_seed(2).public_key();
                fetcher.reconcile(&[a.clone(), b.clone()]);
                let mut sender = WrappedSender::new(limited::LimitedSender::new(
                    SuccessMockSenderInner,
                    Quota::per_second(NZU32!(1)),
                    context.child("rate_limiter"),
                    PeerList::default(),
                ));

                // Have B report missing data, then let its send token refill for the retry.
                fetcher.add_targets(MockKey(1), [b.clone()]);
                fetcher.add_ready(MockKey(1));
                let (id, peer) = send_next(&mut fetcher, &mut sender);
                assert_eq!(fetcher.pop_missing(id, &peer), Some(MockKey(1)));
                fetcher.add_retry(MockKey(1));
                context.sleep(Duration::from_secs(1)).await;

                // Another key consumes A's token while B is ready to accept a retry.
                fetcher.add_targets(MockKey(2), [a.clone()]);
                fetcher.add_ready(MockKey(2));
                fetcher.fetch(&mut sender);
                let weights = [peer_weight(&fetcher, &a), peer_weight(&fetcher, &b)];

                // Make both peers eligible for key 1 while A's token remains unavailable.
                if targeted {
                    fetcher.add_targets(MockKey(1), [a.clone()]);
                } else {
                    fetcher.clear_targets(&MockKey(1));
                }

                // Key 1 must use B's available token, leaving both peer scores and the
                // existing retry count unchanged until a dispatched request completes.
                fetcher.fetch(&mut sender);
                assert_eq!(fetcher.len_pending(), 0);
                assert_eq!(fetcher.len_active(), 2);
                for req in fetcher.requests.values() {
                    assert_eq!(
                        req.peer,
                        if req.key == MockKey(1) {
                            b.clone()
                        } else {
                            a.clone()
                        }
                    );
                }
                assert_eq!(fetcher.retries[&MockKey(1)], 1);
                assert_eq!(
                    [peer_weight(&fetcher, &a), peer_weight(&fetcher, &b)],
                    weights
                );
                assert_cached_weights(&fetcher);
            });
        }
    }

    /// Send availability and observed attempts for tests of local send failures.
    #[derive(Debug, Default)]
    struct SendState {
        /// Peers whose sends the mock accepts.
        ready: AHashSet<PublicKey>,
        /// Keys and peers whose sends the mock rejects, even when the peer is ready.
        rejected: AHashSet<(MockKey, PublicKey)>,
        /// Retry time of a rate limit that the mock reports for every send while it is set.
        limited: Option<SystemTime>,
        /// Every requested key and the peer it was sent to, in order, including failed sends.
        attempts: Vec<(MockKey, PublicKey)>,
        /// Whether unavailable peers report a closed sender instead of rejecting the send.
        closed: bool,
    }

    /// Records every send and accepts only ready peers, except for rejected keys and peers.
    #[derive(Clone, Debug)]
    struct RecordingSender(Arc<RwLock<SendState>>);

    impl UnlimitedSender for RecordingSender {
        type Name = PublicKey;

        fn send(
            &mut self,
            recipients: Recipients<Self::Name>,
            message: impl Into<IoBufs> + Send,
            _priority: bool,
        ) -> Unreliable<Feedback> {
            let Recipients::One(peer) = recipients else {
                unreachable!()
            };
            let message = wire::Message::<MockKey>::decode(message.into().coalesce())
                .expect("request must decode");
            let wire::Payload::Request(key) = message.payload else {
                unreachable!()
            };

            // Failed sends count as attempts too, making repeated visits to a peer observable.
            let mut state = self.0.write();
            let accept = state.ready.contains(&peer)
                && !state.rejected.contains(&(key.clone(), peer.clone()));
            state.attempts.push((key, peer));
            if accept {
                Unreliable::new(Feedback::Ok)
            } else if state.closed {
                Unreliable::new(Feedback::Closed)
            } else {
                Unreliable::Rejected
            }
        }
    }

    impl Sender for RecordingSender {
        type Name = PublicKey;

        fn try_send(
            &mut self,
            recipients: Recipients<Self::Name>,
            message: impl Into<IoBufs> + Send,
            priority: bool,
        ) -> Result<Vec<Self::Name>, SendError> {
            // A rate-limited send still counts as an attempt
            let limited = self.0.read().limited;
            let result = submit(self, recipients, message, priority);
            limited.map_or(result, |until| Err(SendError::Limited(until)))
        }
    }

    /// When every send fails, each eligible peer is tried once and stays eligible for later
    /// requests. Rejected and closed sends leave peer scores and the retry count unchanged.
    #[test]
    fn test_local_send_failures_are_bounded_and_preserve_scores() {
        // Exercise the shared and target pools, rejected and closed sends, and initial and
        // heavily retried keys.
        for targeted in [false, true] {
            for closed in [false, true] {
                for retries in [None, Some(u32::MAX)] {
                    Runner::seeded(0).start(|context| async move {
                        let mut fetcher = create_test_fetcher(context.child("fetcher"));
                        let peers: Vec<_> = (1..=3)
                            .map(|seed| PrivateKey::from_seed(seed).public_key())
                            .collect();
                        fetcher.reconcile(&peers);
                        let state = Arc::new(RwLock::new(SendState {
                            ready: [peers[0].clone()].into_iter().collect(),
                            attempts: Vec::new(),
                            closed,
                            ..Default::default()
                        }));
                        let mut sender = WrappedSender::new(RecordingSender(state.clone()));

                        // A successful fetch gives the first peer a score worth preserving.
                        fetcher.add_targets(MockKey(0), [peers[0].clone()]);
                        fetcher.add_ready(MockKey(0));
                        let (id, peer) = send_next(&mut fetcher, &mut sender);
                        context.sleep(Duration::from_millis(1)).await;
                        let (_, elapsed) = fetcher.pop_response(id, &peer).unwrap();
                        fetcher.record_response(&peer, elapsed, 1024);
                        fetcher.clear(&MockKey(0));
                        let before = peer_weight(&fetcher, &peer);
                        state.write().ready.clear();
                        state.write().attempts.clear();

                        // Make every send fail. A targeted key must consider only its targets.
                        // An unrestricted key must consider the entire eligible roster.
                        let key = MockKey(1);
                        let eligible = if targeted { &peers[..2] } else { &peers[..] };
                        if targeted {
                            fetcher.add_targets(key.clone(), eligible.iter().cloned());
                        }
                        if let Some(retries) = retries {
                            fetcher.retries.insert(key.clone(), retries);
                        }
                        fetcher.add_ready(key.clone());
                        fetcher.fetch(&mut sender);

                        // Exact distinct attempt counts catch a repeated peer, while the
                        // score, retry count, and cached weights must remain unchanged.
                        assert_eq!(fetcher.len_active(), 0);
                        assert_eq!(fetcher.len_pending(), 1);
                        assert_eq!(state.read().attempts.len(), eligible.len());
                        assert_eq!(
                            state
                                .read()
                                .attempts
                                .iter()
                                .map(|(_, peer)| peer.clone())
                                .collect::<AHashSet<_>>(),
                            eligible.iter().cloned().collect()
                        );
                        assert_eq!(peer_weight(&fetcher, &peer), before);
                        assert_eq!(fetcher.retries.get(&key).copied(), retries);
                        assert_eq!(
                            fetcher.get_pending_deadline(),
                            Some(context.current() + fetcher.retry_delay)
                        );
                        assert_cached_weights(&fetcher);

                        // Once the sender is available, the next call can use the same peer.
                        // Temporary exclusions must not survive the earlier failed sends.
                        state.write().ready.insert(peer.clone());
                        state.write().attempts.clear();
                        context
                            .sleep_until(fetcher.get_pending_deadline().unwrap())
                            .await;
                        let (_, retried) = send_next(&mut fetcher, &mut sender);
                        assert_eq!(retried, peer);
                        assert!(state.read().attempts.len() <= eligible.len());
                        assert_eq!(peer_weight(&fetcher, &peer), before);
                        assert_eq!(fetcher.retries.get(&key).copied(), retries);
                        assert_cached_weights(&fetcher);
                    });
                }
            }
        }
    }

    #[test]
    fn test_failed_scan_tries_each_peer_once() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peers: Vec<_> = (1..=3)
                .map(|seed| PrivateKey::from_seed(seed).public_key())
                .collect();
            fetcher.reconcile(&peers);
            let state = Arc::new(RwLock::new(SendState {
                ready: AHashSet::new(),
                attempts: Vec::new(),
                closed: false,
                ..Default::default()
            }));
            let mut sender = WrappedSender::new(RecordingSender(state.clone()));

            // The first key uses both targets. Only one untried target remains for the second key,
            // and the third has no untried peers.
            fetcher.add_targets(MockKey(1), peers[..2].iter().cloned());
            fetcher.add_targets(MockKey(2), peers[1..].iter().cloned());
            for key in 1..=3 {
                fetcher.add_ready(MockKey(key));
            }
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_pending(), 3);
            let attempts = state.read().attempts.clone();
            assert_eq!(attempts.len(), peers.len());
            let tried = |key| {
                attempts
                    .iter()
                    .filter(|(attempted, _)| *attempted == MockKey(key))
                    .map(|(_, peer)| peer.clone())
                    .collect::<AHashSet<_>>()
            };
            assert_eq!(tried(1), peers[..2].iter().cloned().collect());
            assert_eq!(tried(2), [peers[2].clone()].into_iter().collect());
            assert!(tried(3).is_empty());
        });
    }

    /// Runs a scan in which every send fails, over peers A, B and C and a local peer. Every key
    /// has `retries` unresolved requests, and key `i` targets the peers at the indices in
    /// `keys[i]`, or has no targets if it is `None`. Returns the send attempts and the next value
    /// of the random stream.
    fn failed_scan(retries: u32, keys: &[Option<&[usize]>]) -> (Vec<(MockKey, PublicKey)>, u64) {
        let keys: Vec<Option<Vec<usize>>> =
            keys.iter().map(|key| key.map(<[usize]>::to_vec)).collect();
        Runner::seeded(0).start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peers: Vec<_> = (1..=3)
                .map(|seed| PrivateKey::from_seed(seed).public_key())
                .collect();

            // The local peer has zero weight, so the skip must count positive weights
            let me = PrivateKey::from_seed(0).public_key();
            fetcher.reconcile(&[peers.clone(), vec![me]].concat());
            let state = Arc::new(RwLock::new(SendState {
                ready: AHashSet::new(),
                attempts: Vec::new(),
                closed: false,
                ..Default::default()
            }));
            let mut sender = WrappedSender::new(RecordingSender(state.clone()));

            for (key, targets) in keys.into_iter().enumerate() {
                let key = MockKey(key as u8);
                if let Some(targets) = targets {
                    fetcher.add_targets(key.clone(), targets.iter().map(|&i| peers[i].clone()));
                }
                fetcher.retries.insert(key.clone(), retries);
                fetcher.add_ready(key);
            }
            fetcher.fetch(&mut sender);
            let attempts = state.read().attempts.clone();
            (attempts, fetcher.context.next_u64())
        })
    }

    /// The fetcher skips the random draw if it already tried all eligible peers for earlier keys.
    #[test]
    fn test_failed_scan_skips_keys_without_untried_peers() {
        // A first key without targets tries every peer. Later keys without targets, or with
        // targets that it tried, leave the random stream where the first key left it.
        let first_only = failed_scan(0, &[None]);
        assert_eq!(first_only.0.len(), 3);
        assert_eq!(failed_scan(0, &[None, None, None, None]), first_only);
        let both: &[usize] = &[0, 1];
        assert_eq!(
            failed_scan(0, &[None, Some(both), Some(both), Some(both)]),
            first_only
        );

        // A first key that targets A and B tries both. Later keys that target only A draw
        // nothing, although C is eligible and untried.
        let first_only = failed_scan(0, &[Some(both)]);
        assert_eq!(first_only.0.len(), 2);
        let first: &[usize] = &[0];
        assert_eq!(
            failed_scan(0, &[Some(both), Some(first), Some(first)]),
            first_only
        );
    }

    /// A key draws only from its eligible peers that the scan has not tried, as if the tried
    /// peers were not eligible.
    #[test]
    fn test_failed_scan_draws_only_untried_peers() {
        let (a, ab, bc, c): (&[usize], &[usize], &[usize], &[usize]) =
            (&[0], &[0, 1], &[1, 2], &[2]);
        for retries in [0, 2] {
            // The first key tries A and B, so the second key draws from C alone.
            let scan = failed_scan(retries, &[Some(ab), Some(bc)]);
            assert_eq!(scan.0.len(), 3);
            assert_eq!(scan, failed_scan(retries, &[Some(ab), Some(c)]));

            // The first key tries A, so the second key, without targets, draws from B and C.
            let scan = failed_scan(retries, &[Some(a), None]);
            assert_eq!(scan.0.len(), 3);
            assert_eq!(scan, failed_scan(retries, &[Some(a), Some(bc)]));
        }
    }

    // Mock sender that accepts every request and submits it to one fixed peer
    #[derive(Clone, Debug)]
    struct RedirectMockSender(PublicKey);

    impl Sender for RedirectMockSender {
        type Name = PublicKey;

        fn try_send(
            &mut self,
            _recipients: Recipients<Self::Name>,
            _message: impl Into<IoBufs> + Send,
            _priority: bool,
        ) -> Result<Vec<Self::Name>, SendError> {
            Ok(vec![self.0.clone()])
        }
    }

    /// An accepted submission that does not include the selected peer is a failed submission.
    #[test]
    fn test_accepted_submission_without_selected_peer_fails() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peer = PrivateKey::from_seed(1).public_key();
            let other = PrivateKey::from_seed(2).public_key();
            fetcher.reconcile(slice::from_ref(&peer));

            // Give the peer a score that a failure penalty would lower.
            fetcher.record_response(&peer, Duration::from_millis(1), 1_024);
            let before = peer_weight(&fetcher, &peer);
            let mut sender = WrappedSender::new(RedirectMockSender(other));

            fetcher.add_ready(MockKey(1));
            fetcher.fetch(&mut sender);
            assert_eq!(fetcher.len_active(), 0);
            assert_eq!(fetcher.len_pending(), 1);
            assert_eq!(
                fetcher.get_pending_deadline(),
                Some(context.current() + fetcher.retry_delay)
            );
            assert_eq!(peer_weight(&fetcher, &peer), before);
        });
    }

    /// Returns the key and peer of the only active request.
    fn only_active(fetcher: &Fetcher<Context, PublicKey, MockKey>) -> (MockKey, PublicKey) {
        assert_eq!(fetcher.len_active(), 1);
        let req = fetcher.requests.values().next().unwrap();
        (req.key.clone(), req.peer.clone())
    }

    /// A key whose submission fails locally moves behind the other due keys, so the next pass
    /// sends a later key to the same peer. The later key can be fresh or a due retry.
    #[test]
    fn test_failed_key_yields_to_another_key_for_the_same_peer() {
        for retry in [false, true] {
            Runner::default().start(|context| async move {
                let mut fetcher = create_test_fetcher(context.child("fetcher"));
                let peer = PrivateKey::from_seed(1).public_key();
                fetcher.reconcile(slice::from_ref(&peer));
                let (a, b) = (MockKey(1), MockKey(2));
                let state = Arc::new(RwLock::new(SendState {
                    ready: [peer.clone()].into_iter().collect(),
                    rejected: [(a.clone(), peer.clone())].into_iter().collect(),
                    ..Default::default()
                }));
                let mut sender = WrappedSender::new(RecordingSender(state.clone()));

                // A is queued first. B is fresh, or a retry that comes due when the first pass
                // starts. A retry B has the deadline that A takes in that pass and an earlier
                // sequence number.
                fetcher.add_ready(a.clone());
                if retry {
                    fetcher.add_retry(b.clone());
                    context.sleep(fetcher.retry_delay).await;
                } else {
                    fetcher.add_ready(b.clone());
                }

                // The sender rejects A, so B finds no untried peer.
                fetcher.fetch(&mut sender);
                assert_eq!(state.read().attempts, [(a.clone(), peer.clone())]);
                assert_eq!(fetcher.len_active(), 0);
                assert_eq!(fetcher.len_pending(), 2);
                let wake = context.current() + fetcher.retry_delay;
                assert_eq!(fetcher.get_pending_deadline(), Some(wake));

                // At the wake, B goes first and the peer accepts it. A stays pending, and no
                // retry count changes.
                context.sleep_until(wake).await;
                fetcher.fetch(&mut sender);
                assert_eq!(
                    state.read().attempts,
                    [(a.clone(), peer.clone()), (b.clone(), peer.clone())]
                );
                assert_eq!(only_active(&fetcher), (b.clone(), peer));
                assert_eq!(fetcher.len_pending(), 1);
                assert!(fetcher.pending.contains(&a));
                assert_eq!(fetcher.retries.get(&a), None);
                assert_eq!(fetcher.retries.get(&b).copied(), retry.then_some(1));
            });
        }
    }

    /// A key with a failed submission moves behind the other due keys even when the same pass
    /// sends another key, so the next call can send a later key to the peer that failed.
    #[test]
    fn test_failed_key_moves_when_another_key_is_sent() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peers: Vec<_> = (1..=2)
                .map(|seed| PrivateKey::from_seed(seed).public_key())
                .collect();
            fetcher.reconcile(&peers);
            let (a, b, c) = (MockKey(1), MockKey(2), MockKey(3));
            let state = Arc::new(RwLock::new(SendState {
                ready: peers.iter().cloned().collect(),
                rejected: [(a.clone(), peers[0].clone())].into_iter().collect(),
                ..Default::default()
            }));
            let mut sender = WrappedSender::new(RecordingSender(state.clone()));

            // A and B target the first peer, and C targets the second.
            for (key, peer) in [(&a, &peers[0]), (&c, &peers[1]), (&b, &peers[0])] {
                fetcher.add_targets(key.clone(), [peer.clone()]);
                fetcher.add_ready(key.clone());
            }

            // The sender rejects A and accepts C. The next call is due at once.
            fetcher.fetch(&mut sender);
            assert_eq!(
                state.read().attempts,
                [(a.clone(), peers[0].clone()), (c.clone(), peers[1].clone())]
            );
            assert_eq!(only_active(&fetcher), (c, peers[1].clone()));
            assert_eq!(fetcher.get_pending_deadline(), Some(context.current()));

            // Without waiting, the next call sends B to the first peer.
            fetcher.fetch(&mut sender);
            assert_eq!(state.read().attempts.len(), 3);
            assert_eq!(
                state.read().attempts.last(),
                Some(&(b.clone(), peers[0].clone()))
            );
            assert_eq!(fetcher.len_active(), 2);
            assert!(
                fetcher
                    .requests
                    .values()
                    .any(|req| req.key == b && req.peer == peers[0])
            );
            assert_eq!(fetcher.len_pending(), 1);
            assert!(fetcher.pending.contains(&a));
        });
    }

    /// Only the first key with a failed submission moves. A targets P. B targets P and Q, and the
    /// sender rejects A on P and B on Q. If both keys moved in order, A would take P first in
    /// every pass and B would never try P.
    #[test]
    fn test_only_first_failed_key_moves() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let p = PrivateKey::from_seed(1).public_key();
            let q = PrivateKey::from_seed(2).public_key();
            fetcher.reconcile(&[p.clone(), q.clone()]);
            let (a, b) = (MockKey(1), MockKey(2));
            let state = Arc::new(RwLock::new(SendState {
                ready: [p.clone()].into_iter().collect(),
                rejected: [(a.clone(), p.clone())].into_iter().collect(),
                ..Default::default()
            }));
            let mut sender = WrappedSender::new(RecordingSender(state.clone()));
            fetcher.add_targets(a.clone(), [p.clone()]);
            fetcher.add_targets(b.clone(), [p.clone(), q.clone()]);
            fetcher.add_ready(a.clone());
            fetcher.add_ready(b.clone());

            // A fails on P, so B can only try Q, where it fails too.
            fetcher.fetch(&mut sender);
            assert_eq!(
                state.read().attempts,
                [(a.clone(), p.clone()), (b.clone(), q.clone())]
            );
            assert_eq!(fetcher.len_active(), 0);
            assert_eq!(fetcher.len_pending(), 2);

            // At the wake, B goes first. It can try Q again before P accepts it.
            state.write().attempts.clear();
            context
                .sleep_until(fetcher.get_pending_deadline().unwrap())
                .await;
            fetcher.fetch(&mut sender);
            let attempts = state.read().attempts.clone();
            assert!(
                attempts == [(b.clone(), p.clone())]
                    || attempts == [(b.clone(), q), (b.clone(), p.clone())],
                "{attempts:?}"
            );
            assert_eq!(only_active(&fetcher), (b, p));
            assert_eq!(fetcher.len_pending(), 1);
            assert!(fetcher.pending.contains(&a));
        });
    }

    /// A rate limit is not a failed submission. The pass tries the limited peer once for all keys,
    /// keeps their order and wakes at the refill.
    #[test]
    fn test_rate_limited_peer_is_tried_once_and_keeps_order() {
        Runner::default().start(|context| async move {
            let mut fetcher = create_test_fetcher(context.child("fetcher"));
            let peer = PrivateKey::from_seed(1).public_key();
            fetcher.reconcile(slice::from_ref(&peer));
            let refill = context.current() + Duration::from_secs(1);
            let state = Arc::new(RwLock::new(SendState {
                ready: [peer.clone()].into_iter().collect(),
                limited: Some(refill),
                ..Default::default()
            }));
            let mut sender = WrappedSender::new(RecordingSender(state.clone()));
            let (a, b) = (MockKey(1), MockKey(2));
            fetcher.add_ready(a.clone());
            fetcher.add_ready(b);

            fetcher.fetch(&mut sender);
            assert_eq!(state.read().attempts, [(a.clone(), peer)]);
            assert_eq!(fetcher.len_active(), 0);
            assert_eq!(fetcher.len_pending(), 2);
            assert_eq!(fetcher.get_pending_deadline(), Some(refill));
            assert_eq!(fetcher.pending.peek().map(|(key, _)| key), Some(&a));
        });
    }
}
