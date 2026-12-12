use super::bandwidth::{self, Flow, Rate};
use crate::Channel;
use commonware_cryptography::PublicKey;
use commonware_runtime::IoBuf;
use commonware_utils::{BigRationalExt, time::SYSTEM_TIME_PRECISION};
use num_rational::BigRational;
use num_traits::Zero;
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    num::NonZeroUsize,
    time::{Duration, SystemTime},
};
use tracing::trace;

/// Outcome of a message. It is waiting to be delivered at `deliver_at`, or it was lost on the
/// link after being sent, or it was dropped by a full backlog and never sent.
#[derive(Clone, Debug)]
pub struct Completion<P: PublicKey> {
    pub origin: P,
    pub recipient: P,
    pub channel: Channel,
    pub message: IoBuf,
    pub deliver_at: Option<SystemTime>,
    pub sent: bool,
}

impl<P: PublicKey> Completion<P> {
    /// Creates a completion for a delivered message.
    const fn delivered(
        origin: P,
        recipient: P,
        channel: Channel,
        message: IoBuf,
        deliver_at: SystemTime,
    ) -> Self {
        Self {
            origin,
            recipient,
            channel,
            message,
            deliver_at: Some(deliver_at),
            sent: true,
        }
    }

    /// Creates a completion for a message that was sent and lost on the link.
    const fn dropped(origin: P, recipient: P, channel: Channel, message: IoBuf) -> Self {
        Self {
            origin,
            recipient,
            channel,
            message,
            deliver_at: None,
            sent: true,
        }
    }

    /// Creates a completion for a message that a full backlog dropped before it was sent.
    const fn rejected(origin: P, recipient: P, channel: Channel, message: IoBuf) -> Self {
        Self {
            origin,
            recipient,
            channel,
            message,
            deliver_at: None,
            sent: false,
        }
    }
}

/// Message that is queued to be sent.
#[derive(Clone, Debug)]
struct Queued {
    channel: Channel,
    message: IoBuf,
    latency: Duration,
    should_deliver: bool,
}

/// Messages waiting to be sent on a link. Priority messages are sent first.
#[derive(Default)]
struct Backlog {
    high: VecDeque<Queued>,
    low: VecDeque<Queued>,
}

/// Bandwidth limits for a peer (bytes per second, `None` => unlimited).
#[derive(Clone, Debug)]
struct Bandwidth {
    egress: Option<u128>,
    ingress: Option<u128>,
}

/// Status of a flow (a single transmission request).
#[derive(Clone, Debug)]
struct Status<P: PublicKey> {
    origin: P,
    recipient: P,
    latency: Duration,
    channel: Channel,
    message: IoBuf,
    delivered: bool,
    remaining: BigRational,
    rate: Rate,
    last_update: SystemTime,
}

/// Deterministic scheduler responsible for simulating link bandwidth and delivery ordering.
///
/// Orchestration overview:
///
/// - `enqueue` is the entry point for sending. Until the first `limit` call it completes the
///   message at once without queueing. After that it settles due events and drops the message
///   if the backlog for its priority is full. If there is room, it queues the message and calls
///   `launch` to start a new flow when the pair is idle. When a flow starts, `begin` installs
///   it and invokes `rebalance` to recompute rates.
///
/// - The runtime drives progression with `next` and `advance`. `next` reports the next bandwidth
///   event. `advance(now)` drains events due by `now` in time order, using `rebalance` to advance
///   active flows and `finish` to finalize completed ones.
///
/// - `finish` emits a `Completion` for each flow and tries to `launch` the next queued message
///   for that pair so back-to-back transmissions start without another outer tick. Flows that
///   finish immediately are finalized in the same pass.
///
/// - `disconnect` ends a pair's link. It discards the pair's unsent messages without a
///   `Completion` and forgets its last arrival, so the scheduler holds no state for a pair
///   without a link.
pub struct State<P: PublicKey> {
    bandwidth_caps: BTreeMap<P, Bandwidth>,
    backlog_caps: BTreeMap<P, NonZeroUsize>,
    next_flow_id: u64,
    active_flows: BTreeMap<(P, P), u64>,
    all_flows: BTreeMap<u64, Status<P>>,
    queued: BTreeMap<(P, P), Backlog>,
    last_arrival_complete: BTreeMap<(P, P), SystemTime>,
    next_bandwidth_event: Option<SystemTime>,
}

impl<P: PublicKey> State<P> {
    /// Creates a new scheduler.
    pub const fn new() -> Self {
        Self {
            bandwidth_caps: BTreeMap::new(),
            backlog_caps: BTreeMap::new(),
            next_flow_id: 0,
            active_flows: BTreeMap::new(),
            all_flows: BTreeMap::new(),
            queued: BTreeMap::new(),
            last_arrival_complete: BTreeMap::new(),
            next_bandwidth_event: None,
        }
    }

    /// Records the latest bandwidth limits for `peer`.
    pub fn limit(
        &mut self,
        now: SystemTime,
        peer: &P,
        egress: Option<usize>,
        ingress: Option<usize>,
    ) -> Vec<Completion<P>> {
        // Settle the events due before the limits change
        let mut completions = self.advance(now);

        // Update bandwidth limits
        self.bandwidth_caps.insert(
            peer.clone(),
            Bandwidth {
                egress: egress.map(|bps| bps as u128),
                ingress: ingress.map(|bps| bps as u128),
            },
        );

        // Attempt to rebalance flows
        let completed = self.rebalance(now);
        completions.extend(self.finish(completed, now));
        completions
    }

    /// Records how many waiting messages of each priority a link from `peer` accepts before it
    /// drops the next one. Messages that already wait stay, and `None` removes the limit.
    pub fn limit_backlog(&mut self, peer: &P, messages: Option<NonZeroUsize>) {
        match messages {
            Some(messages) => self.backlog_caps.insert(peer.clone(), messages),
            None => self.backlog_caps.remove(peer),
        };
    }

    /// Ends the link from `origin` to `recipient`, after settling the events due by `now`.
    ///
    /// The link's waiting messages and the one being sent are discarded without completing, and
    /// the bandwidth of the discarded transfer returns to the transfers that remain. The pair's
    /// last arrival is forgotten, so a later link starts with nothing held over.
    pub fn disconnect(&mut self, now: SystemTime, origin: &P, recipient: &P) -> Vec<Completion<P>> {
        // Settle the events due before the link ends
        let mut completions = self.advance(now);

        // Forget the pair's waiting messages and its last arrival
        let key = (origin.clone(), recipient.clone());
        self.queued.remove(&key);
        self.last_arrival_complete.remove(&key);

        // Discard the message being sent and share its bandwidth among the remaining flows
        if let Some(flow_id) = self.active_flows.remove(&key) {
            self.all_flows.remove(&flow_id);
            let completed = self.rebalance(now);
            completions.extend(self.finish(completed, now));
        }
        completions
    }

    /// Returns the egress bandwidth limit for `peer`.
    fn egress_cap(&self, peer: &P) -> Option<u128> {
        self.bandwidth_caps
            .get(peer)
            .and_then(|limits| limits.egress)
    }

    /// Returns the ingress bandwidth limit for `peer`.
    fn ingress_cap(&self, peer: &P) -> Option<u128> {
        self.bandwidth_caps
            .get(peer)
            .and_then(|limits| limits.ingress)
    }

    /// Returns the time of the next bandwidth event.
    pub const fn next(&self) -> Option<SystemTime> {
        self.next_bandwidth_event
    }

    /// Advances the simulation to `now`, draining any completed transmissions.
    pub fn advance(&mut self, now: SystemTime) -> Vec<Completion<P>> {
        // Process all events until we arrive at now
        let mut completions = Vec::new();
        while let Some(event) = self.next_bandwidth_event.filter(|event| *event <= now) {
            let completed = self.rebalance(event);
            completions.extend(self.finish(completed, event));
        }

        completions
    }

    /// Enqueue a message for transmission.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        now: SystemTime,
        origin: P,
        recipient: P,
        channel: Channel,
        message: IoBuf,
        latency: Duration,
        should_deliver: bool,
        priority: bool,
    ) -> Vec<Completion<P>> {
        // Until the first `limit` call a message takes no time to send and nothing waits
        if self.bandwidth_caps.is_empty() {
            let completion = self.register_completion(
                origin,
                recipient,
                channel,
                message,
                now,
                latency,
                should_deliver,
            );
            return vec![completion];
        }

        // Settle the events due before this message is sent
        let mut completions = self.advance(now);

        // Queue the message unless its priority backlog is full
        let cap = self.backlog_caps.get(&origin).copied();
        let backlog = self
            .queued
            .entry((origin.clone(), recipient.clone()))
            .or_default();
        let queue = if priority {
            &mut backlog.high
        } else {
            &mut backlog.low
        };
        if cap.is_some_and(|cap| queue.len() >= cap.get()) {
            trace!(
                ?origin,
                ?recipient,
                reason = "full backlog",
                "dropping message",
            );
            completions.push(Completion::rejected(origin, recipient, channel, message));
            return completions;
        }
        queue.push_back(Queued {
            channel,
            message,
            latency,
            should_deliver,
        });

        // Start sending if the link is idle and finalize any immediate completions
        let completed = self.launch(origin, recipient, now);
        completions.extend(self.finish(completed, now));
        completions
    }

    /// Recomputes bandwidth allocations and removes the flows that finished in the interval,
    /// returning them for `finish`.
    fn rebalance(&mut self, now: SystemTime) -> Vec<(u64, Status<P>)> {
        let mut active: Vec<Flow<P>> = Vec::new();
        let mut finished: Vec<(u64, Status<P>)> = self
            .all_flows
            .extract_if(.., |&flow_id, meta| {
                // Account for bytes already in flight since the last tick
                if !meta.remaining.is_zero() {
                    let elapsed = now
                        .duration_since(meta.last_update)
                        .unwrap_or(Duration::ZERO);
                    if !elapsed.is_zero() {
                        meta.remaining =
                            bandwidth::transfer(&meta.rate, elapsed, meta.remaining.clone());
                    }
                }
                meta.last_update = now;

                // A flow whose transfer is complete leaves the map for `finish`. The rest stay
                // tracked and take part in the allocation.
                if meta.remaining.is_zero() {
                    return true;
                }
                active.push(Flow {
                    id: flow_id,
                    origin: meta.origin.clone(),
                    recipient: meta.recipient.clone(),
                    delivered: meta.delivered,
                });
                false
            })
            .collect();
        if active.is_empty() {
            self.next_bandwidth_event = None;
            return finished;
        }

        let mut egress_cap = |pk: &P| self.egress_cap(pk);
        let mut ingress_cap = |pk: &P| self.ingress_cap(pk);
        let allocations = bandwidth::allocate(&active, &mut egress_cap, &mut ingress_cap);
        let mut earliest: Option<Duration> = None;
        for (flow_id, rate) in allocations {
            let Entry::Occupied(mut entry) = self.all_flows.entry(flow_id) else {
                continue;
            };

            // An unlimited flow finishes at once.
            if matches!(rate, Rate::Unlimited) {
                finished.push(entry.remove_entry());
                continue;
            }

            // A finite rate applies from `now`, and the time it needs to drain the remaining bytes
            // is a candidate for the next bandwidth event.
            let meta = entry.get_mut();
            meta.rate = rate;
            meta.last_update = now;
            if let Some(duration) = bandwidth::duration(&meta.rate, &meta.remaining) {
                // Ensure the scheduled event advances by at least the platform precision so
                // `SystemTime` actually moves forward on coarse clocks.
                let duration = if duration.is_zero() {
                    Duration::ZERO
                } else {
                    duration.max(SYSTEM_TIME_PRECISION)
                };
                earliest = earliest.map_or(Some(duration), |current| Some(current.min(duration)));
            }
        }

        // Record the next time at which a bandwidth event should fire. When the earliest finish
        // lies beyond the last instant the clock can hold, no event is scheduled and the flows
        // wait for a later call to plan them again.
        self.next_bandwidth_event = earliest.and_then(|duration| now.checked_add(duration));

        finished
    }

    /// Finalizes finished flows and starts follow-on work.
    fn finish(
        &mut self,
        mut finished: Vec<(u64, Status<P>)>,
        now: SystemTime,
    ) -> Vec<Completion<P>> {
        // Flows that finish at one instant are finalized in the order they started, which is
        // ascending flow id.
        finished.sort_unstable_by_key(|(flow_id, _)| *flow_id);
        let mut pending = VecDeque::from(finished);
        let mut outcomes = Vec::new();
        while let Some((_, meta)) = pending.pop_front() {
            let Status {
                origin,
                recipient,
                latency,
                channel,
                message,
                delivered,
                ..
            } = meta;

            let key = (origin.clone(), recipient.clone());
            self.active_flows.remove(&key);

            outcomes.push(self.register_completion(
                origin.clone(),
                recipient.clone(),
                channel,
                message,
                now,
                latency,
                delivered,
            ));

            // Existing flows have already advanced to `now`, and the caps stay fixed here. Any
            // flow finished by this launch must be the new one. Its id exceeds every pending id,
            // so appending preserves finalization order.
            pending.extend(self.launch(origin, recipient, now));
        }

        outcomes
    }

    /// Returns the completion of a message that finished sending on its link at `sent`.
    ///
    /// A delivered message arrives its latency after `sent`, or with the last delivered message
    /// ahead of it when that one arrives later. Below, B would overtake A, so it arrives with A.
    /// C's own arrival is later, so it arrives its latency after it is sent.
    ///
    /// ```text
    ///   sender     |==A==|=B=|=C=|
    ///   arrives                  A,B           C
    /// ```
    #[allow(clippy::too_many_arguments)]
    fn register_completion(
        &mut self,
        origin: P,
        recipient: P,
        channel: Channel,
        message: IoBuf,
        sent: SystemTime,
        latency: Duration,
        delivered: bool,
    ) -> Completion<P> {
        if !delivered {
            trace!(
                ?origin,
                ?recipient,
                reason = "random link failure",
                "dropping message",
            );
            return Completion::dropped(origin, recipient, channel, message);
        }

        // Only a delivered message moves the link's last arrival
        let arrival = sent
            .checked_add(latency)
            .expect("latency overflow computing arrival completion");
        let last = self
            .last_arrival_complete
            .entry((origin.clone(), recipient.clone()))
            .or_insert(arrival);
        *last = arrival.max(*last);
        Completion::delivered(origin, recipient, channel, message, *last)
    }

    /// Attempts to start a new flow for the pair, returning the flows that finished in the
    /// rebalance this triggers.
    fn launch(&mut self, origin: P, recipient: P, now: SystemTime) -> Vec<(u64, Status<P>)> {
        let key = (origin.clone(), recipient.clone());
        if self.active_flows.contains_key(&key) {
            return Vec::new();
        }

        // Take the next message, dropping the backlog once it is empty
        let Entry::Occupied(mut backlog) = self.queued.entry(key.clone()) else {
            return Vec::new();
        };
        let Backlog { high, low } = backlog.get_mut();
        let entry = high
            .pop_front()
            .or_else(|| low.pop_front())
            .expect("a stored backlog must hold a message");
        if high.is_empty() && low.is_empty() {
            backlog.remove();
        }

        let flow_id = self.next_flow_id;
        self.next_flow_id += 1;
        self.active_flows.insert(key, flow_id);
        self.begin(origin, recipient, flow_id, entry, now)
    }

    /// Materializes a flow record and rebalances, returning the flows that finished.
    fn begin(
        &mut self,
        origin: P,
        recipient: P,
        flow_id: u64,
        entry: Queued,
        now: SystemTime,
    ) -> Vec<(u64, Status<P>)> {
        let Queued {
            channel,
            message,
            latency,
            should_deliver,
        } = entry;

        let deliver = should_deliver && origin != recipient;
        let remaining = BigRational::from_usize(message.len());

        self.all_flows.insert(
            flow_id,
            Status {
                origin: origin.clone(),
                recipient: recipient.clone(),
                latency,
                channel,
                message,
                delivered: deliver,
                remaining,
                rate: Rate::Finite(BigRational::zero()),
                last_update: now,
            },
        );

        trace!(
            ?origin,
            ?recipient,
            latency_ms = latency.as_millis(),
            delivered = deliver,
            "sending message",
        );

        self.rebalance(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_utils::{NZUsize, SystemTimeExt};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const CHANNEL: Channel = 0;

    fn key(seed: u64) -> ed25519::PublicKey {
        ed25519::PrivateKey::from_seed(seed).public_key()
    }

    #[test]
    fn queue_immediate_completion_with_unlimited_capacity() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(1);
        let recipient = key(2);

        let completions = state.enqueue(
            now,
            origin,
            recipient,
            CHANNEL,
            IoBuf::from(b"hello"),
            Duration::ZERO,
            true,
            false,
        );

        assert_eq!(completions.len(), 1);
        let completion = &completions[0];
        assert_eq!(completion.deliver_at, Some(now));
    }

    #[test]
    fn queue_dropped_message_records_outcome() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(3);
        let recipient = key(4);

        let completions = state.enqueue(
            now,
            origin,
            recipient,
            CHANNEL,
            IoBuf::from(b"drop"),
            Duration::ZERO,
            false,
            false,
        );

        assert_eq!(completions.len(), 1);
        assert!(completions[0].deliver_at.is_none());
    }

    #[test]
    fn rebalance_schedules_event_for_huge_transfers() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(20);
        let recipient = key(21);

        // Configure bandwidth constraints so the flow is limited by both peers.
        assert!(state.limit(now, &origin, Some(1), None).is_empty());
        assert!(state.limit(now, &recipient, None, Some(1)).is_empty());

        // Enqueue a small message to create the flow entry.
        let completions = state.enqueue(
            now,
            origin.clone(),
            recipient.clone(),
            CHANNEL,
            IoBuf::from(b"x"),
            Duration::ZERO,
            true,
            false,
        );
        assert!(completions.is_empty());

        // Rebalance to schedule the bandwidth event
        let _ = state.rebalance(now);
        assert!(state.next().is_some(), "bandwidth event must be scheduled");
    }

    #[test]
    fn fifo_delivery_per_pair() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(10);
        let recipient = key(11);
        let make_bytes = |value: u8| IoBuf::from(vec![value; 1_000]);

        let completions = state.limit(now, &origin, Some(1_000), None);
        assert!(completions.is_empty());

        let completions = state.enqueue(
            now,
            origin.clone(),
            recipient.clone(),
            CHANNEL,
            make_bytes(1),
            Duration::from_secs(2),
            true,
            false,
        );
        assert!(completions.is_empty());

        let first_finish = state.next().expect("first completion scheduled");
        assert_eq!(first_finish, now + Duration::from_secs(1));

        let completions = state.advance(first_finish);
        assert_eq!(completions.len(), 1);
        let completion_a = &completions[0];
        assert_eq!(
            completion_a.deliver_at,
            Some(first_finish + Duration::from_secs(2))
        );

        let completions = state.enqueue(
            first_finish,
            origin.clone(),
            recipient,
            CHANNEL,
            make_bytes(2),
            Duration::ZERO,
            true,
            false,
        );
        assert!(completions.is_empty());

        let second_finish = state.next().expect("second completion scheduled");
        assert_eq!(second_finish, first_finish + Duration::from_secs(1));

        // The second message has no latency and finishes sending 1s before the first arrives,
        // so it arrives with the first.
        let completions = state.advance(second_finish);
        assert_eq!(completions.len(), 1);
        let completion_b = &completions[0];
        assert_eq!(
            completion_b.deliver_at,
            Some(second_finish + Duration::from_secs(1))
        );
        assert_eq!(completion_b.message.len(), 1_000);
        assert_eq!(completion_b.message.as_ref()[0], 2);
    }

    #[test]
    fn staggered_latencies_allow_overlap() {
        let mut state = State::new();
        let start = SystemTime::UNIX_EPOCH;
        let origin = key(21);
        let recipient = key(22);

        let completions = state.limit(start, &origin, Some(500_000), None); // 500 KB/s
        assert!(completions.is_empty());

        let msg_a = IoBuf::from(vec![0xAA; 1_000_000]);
        let msg_b = IoBuf::from(vec![0xBB; 500_000]);

        let completions = state.enqueue(
            start,
            origin.clone(),
            recipient.clone(),
            CHANNEL,
            msg_a.clone(),
            Duration::from_millis(500),
            true,
            false,
        );
        assert!(completions.is_empty());

        let completions = state.enqueue(
            start,
            origin.clone(),
            recipient,
            CHANNEL,
            msg_b.clone(),
            Duration::from_millis(100),
            true,
            false,
        );
        assert!(completions.is_empty());

        let first_finish = state.next().expect("message A completion scheduled");
        assert_eq!(first_finish, start + Duration::from_millis(2000));

        let completions = state.advance(first_finish);
        assert_eq!(completions.len(), 1);
        let completion_a = &completions[0];
        assert_eq!(completion_a.message.len(), msg_a.len());
        assert_eq!(
            completion_a.deliver_at,
            Some(first_finish + Duration::from_millis(500))
        );

        // Message B is sent while A is still arriving
        let second_finish = state.next().expect("message B completion scheduled");
        assert_eq!(second_finish, first_finish + Duration::from_secs(1));

        let completions = state.advance(second_finish);
        assert_eq!(completions.len(), 1);
        let completion_b = &completions[0];
        assert_eq!(completion_b.message.len(), msg_b.len());
        assert_eq!(
            completion_b.deliver_at,
            Some(start + Duration::from_millis(3100))
        );
    }

    #[test]
    fn advancing_long_after_next_drains_once() {
        let mut state = State::new();
        let start = SystemTime::UNIX_EPOCH;
        let origin = key(42);
        let recipient = key(43);

        let completions = state.limit(start, &origin, Some(1_000), None);
        assert!(completions.is_empty());

        state.enqueue(
            start,
            origin.clone(),
            recipient.clone(),
            CHANNEL,
            IoBuf::from([7u8; 1_000].as_ref()),
            Duration::from_millis(250),
            true,
            false,
        );

        let first_deadline = state.next().expect("bandwidth event scheduled");
        assert_eq!(first_deadline, start + Duration::from_secs(1));

        let late_time = first_deadline + Duration::from_secs(5);
        let completions = state.advance(late_time);
        assert_eq!(completions.len(), 1);

        let completion = &completions[0];
        assert_eq!(completion.origin, origin);
        assert_eq!(completion.recipient, recipient);
        assert_eq!(
            completion.deliver_at,
            Some(first_deadline + Duration::from_millis(250))
        );

        assert!(state.next().is_none());

        let more = state.advance(late_time + Duration::from_secs(1));
        assert!(more.is_empty());
    }

    #[test]
    fn advancing_to_past_instants_is_noop() {
        let mut state = State::new();
        let start = SystemTime::UNIX_EPOCH;
        let origin = key(44);
        let recipient = key(45);

        let completions = state.limit(start, &origin, Some(1_000), None);
        assert!(completions.is_empty());

        state.enqueue(
            start,
            origin.clone(),
            recipient,
            CHANNEL,
            IoBuf::from([0xAB; 1_000].as_ref()),
            Duration::ZERO,
            true,
            false,
        );

        let deadline = state.next().expect("completion scheduled");
        let completions = state.advance(deadline);
        assert_eq!(completions.len(), 1);
        assert!(completions[0].deliver_at.is_some());

        let more = state.advance(deadline);
        assert!(more.is_empty());

        let more = state.advance(UNIX_EPOCH);
        assert!(more.is_empty());
    }

    #[test]
    fn unconstrained_delivery_is_immediate() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(46);
        let recipient = key(47);

        let completions = state.enqueue(
            now,
            origin.clone(),
            recipient.clone(),
            CHANNEL,
            IoBuf::from(b"first"),
            Duration::from_millis(100),
            true,
            false,
        );
        assert_eq!(completions.len(), 1);
        assert_eq!(
            completions[0].deliver_at,
            Some(now + Duration::from_millis(100))
        );

        let completions = state.enqueue(
            now,
            origin,
            recipient,
            CHANNEL,
            IoBuf::from(b"second"),
            Duration::from_millis(50),
            true,
            false,
        );
        assert_eq!(completions.len(), 1);
        assert_eq!(
            completions[0].deliver_at,
            Some(now + Duration::from_millis(100)) // must still be FIFO
        );

        assert!(state.next().is_none());
    }

    #[test]
    fn launch_serializes_queued_messages() {
        let mut state = State::new();
        let start = SystemTime::UNIX_EPOCH;
        let origin = key(40);
        let recipient = key(41);
        let pair = (origin.clone(), recipient.clone());

        // Restrict egress so flows take measurable time to complete.
        let completions = state.limit(start, &origin, Some(1_000_000), None); // 1 MB/s
        assert!(completions.is_empty());

        // Queue three messages with falling latencies
        for (megabytes, latency) in [(3, 10), (1, 8), (1, 2)] {
            let completions = state.enqueue(
                start,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(vec![0u8; megabytes * 1_000_000]),
                Duration::from_secs(latency),
                true,
                false,
            );
            assert!(completions.is_empty());
        }

        // Each message starts when the previous one finishes sending. The first finishes at 3s
        // and arrives at 13s. The next two would arrive earlier, so all three arrive at 13s.
        for (waiting, megabytes, finish, arrival) in [(2, 3, 3, 13), (1, 1, 4, 13), (0, 1, 5, 13)] {
            assert!(state.active_flows.contains_key(&pair));
            assert_eq!(
                state
                    .queued
                    .get(&pair)
                    .map_or(0, |backlog| backlog.low.len()),
                waiting
            );

            let finish = start + Duration::from_secs(finish);
            assert_eq!(state.next(), Some(finish));
            let completions = state.advance(finish);
            assert_eq!(completions.len(), 1);
            assert_eq!(completions[0].message.len(), megabytes * 1_000_000);
            assert_eq!(
                completions[0].deliver_at,
                Some(start + Duration::from_secs(arrival))
            );
        }

        // Queue drained, no further events expected.
        assert!(!state.active_flows.contains_key(&pair));
        assert!(state.next().is_none());
    }

    #[test]
    fn refresh_rebalances_active_flow() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(50);
        let recipient = key(51);

        let completions = state.limit(now, &origin, Some(1_000), None); // 1 KB/s egress
        assert!(completions.is_empty());

        let msg = IoBuf::from(vec![0xDD; 1_000]);
        let completions = state.enqueue(
            now,
            origin.clone(),
            recipient,
            CHANNEL,
            msg.clone(),
            Duration::ZERO,
            true,
            false,
        );
        assert!(completions.is_empty());

        let finish = state
            .next()
            .expect("completion scheduled under limited bandwidth");
        assert_eq!(finish, now + Duration::from_secs(1));

        let completions = state.limit(now, &origin, None, None); // unlimited egress
        assert_eq!(completions.len(), 1);
        let completion = &completions[0];
        assert_eq!(completion.message.len(), msg.len());
        assert_eq!(completion.deliver_at, Some(now));

        assert!(state.next().is_none());
    }

    #[test]
    fn equal_split_across_destinations() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(30);
        let recipient_b = key(31);
        let recipient_c = key(32);

        let completions = state.limit(now, &origin, Some(1_000), None);
        assert!(completions.is_empty());

        let msg_b = IoBuf::from(vec![0xBB; 1_000]);
        let msg_c = IoBuf::from(vec![0xCC; 1_000]);

        let completions = state.enqueue(
            now,
            origin.clone(),
            recipient_b.clone(),
            CHANNEL,
            msg_b,
            Duration::ZERO,
            true,
            false,
        );
        assert!(completions.is_empty());

        let completions = state.enqueue(
            now,
            origin.clone(),
            recipient_c.clone(),
            CHANNEL,
            msg_c,
            Duration::ZERO,
            true,
            false,
        );
        assert!(completions.is_empty());

        let finish = state.next().expect("completion scheduled");
        assert_eq!(finish, now + Duration::from_secs(2));

        let completions = state.advance(finish);
        assert_eq!(completions.len(), 2);

        let mut recipients: Vec<_> = completions
            .iter()
            .map(|c| {
                assert_eq!(c.message.len(), 1_000);
                assert_eq!(c.deliver_at, Some(finish));
                c.recipient.clone()
            })
            .collect();
        recipients.sort();
        let mut expected = vec![recipient_b, recipient_c];
        expected.sort();
        assert_eq!(recipients, expected);

        assert!(state.next().is_none());
    }

    #[test]
    fn carry_accumulates_across_rebalances() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin_small = key(60);
        let origin_large = key(61);
        let recipient = key(62);

        assert!(
            state
                .limit(now, &origin_small, Some(30_000), None)
                .is_empty()
        );
        assert!(
            state
                .limit(now, &origin_large, Some(30_000), None)
                .is_empty()
        );
        assert!(state.limit(now, &recipient, None, Some(30_000)).is_empty());

        let completions = state.enqueue(
            now,
            origin_small.clone(),
            recipient.clone(),
            CHANNEL,
            IoBuf::from([0xAA].as_ref()),
            Duration::ZERO,
            true,
            false,
        );
        assert!(completions.is_empty());

        let completions = state.enqueue(
            now,
            origin_large.clone(),
            recipient.clone(),
            CHANNEL,
            IoBuf::from(vec![0xBB; 10_000]),
            Duration::ZERO,
            true,
            false,
        );
        assert!(completions.is_empty());

        let mut delivered = Vec::new();
        let mut last_deadline = now;
        while delivered.len() < 2 {
            let deadline = state
                .next()
                .expect("pending transmissions should advertise a deadline");
            assert!(deadline >= last_deadline);
            last_deadline = deadline;

            for completion in state.advance(deadline) {
                assert!(completion.deliver_at.is_some());
                delivered.push(completion.message.len());
            }
        }

        assert_eq!(
            delivered.len(),
            2,
            "flows failed to complete under repeated rebalances"
        );
        delivered.sort();
        assert_eq!(delivered, vec![1, 10_000]);
        assert!(state.next().is_none());
    }

    #[test]
    fn completions_at_one_instant_finish_in_flow_order() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(70);
        let recipient_b = key(71);
        let recipient_c = key(72);

        let completions = state.limit(now, &origin, Some(1_000), None);
        assert!(completions.is_empty());

        // Each pair has followers waiting behind its active transfer.
        for (recipient, len) in [
            (&recipient_b, 100),
            (&recipient_b, 0),
            (&recipient_b, 50),
            (&recipient_c, 100),
            (&recipient_c, 50),
        ] {
            let completions = state.enqueue(
                now,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(vec![0u8; len]),
                Duration::ZERO,
                true,
                false,
            );
            assert!(completions.is_empty());
        }

        // Lifting the cap completes both transfers at once, and each queued message then
        // completes as soon as it starts. Completions are reported in flow order, so a follow-on
        // comes after every earlier flow that completed at the same instant.
        let completions = state.limit(now, &origin, None, None);
        let order: Vec<_> = completions
            .iter()
            .map(|c| (c.recipient.clone(), c.message.len()))
            .collect();
        assert_eq!(
            order,
            vec![
                (recipient_b.clone(), 100),
                (recipient_c.clone(), 100),
                (recipient_b.clone(), 0),
                (recipient_c, 50),
                (recipient_b, 50),
            ]
        );
        assert!(state.next().is_none());
    }

    #[test]
    fn rebalance_returns_finished_flows_without_finalizing() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(80);
        let recipient_b = key(81);
        let recipient_c = key(82);

        let completions = state.limit(now, &origin, Some(1_000), None);
        assert!(completions.is_empty());

        // Two transfers share the cap, with a follower queued behind the first.
        for recipient in [&recipient_b, &recipient_c, &recipient_b] {
            let completions = state.enqueue(
                now,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(vec![0u8; 100]),
                Duration::ZERO,
                true,
                false,
            );
            assert!(completions.is_empty());
        }
        let finish = state.next().expect("completion scheduled");
        assert_eq!(finish, now + Duration::from_millis(200));

        // Rebalancing removes the finished flows but emits nothing and keeps their pairs busy.
        let finished = state.rebalance(finish);
        assert_eq!(
            finished.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert!(state.all_flows.is_empty());
        assert_eq!(state.active_flows.len(), 2);

        // Finalizing emits the completions in flow order and starts the follower.
        let completions = state.finish(finished, finish);
        let delivered: Vec<_> = completions
            .iter()
            .map(|c| (c.recipient.clone(), c.deliver_at))
            .collect();
        assert_eq!(
            delivered,
            vec![
                (recipient_b.clone(), Some(finish)),
                (recipient_c, Some(finish))
            ]
        );
        assert_eq!(state.all_flows.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert_eq!(state.active_flows.get(&(origin, recipient_b)), Some(&2));
        assert_eq!(state.next(), Some(finish + Duration::from_millis(100)));
    }

    #[test]
    fn followers_launched_at_finish_complete_together() {
        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(90);
        let recipients = [key(91), key(92), key(93)];

        let completions = state.limit(now, &origin, Some(3_000), None); // 3 KB/s egress
        assert!(completions.is_empty());

        // Each active transfer has one queued follower.
        for recipient in &recipients {
            for _ in 0..2 {
                let completions = state.enqueue(
                    now,
                    origin.clone(),
                    recipient.clone(),
                    CHANNEL,
                    IoBuf::from(vec![0u8; 1_000]),
                    Duration::ZERO,
                    true,
                    false,
                );
                assert!(completions.is_empty());
            }
        }

        // The first transfers share the cap and finish together, and finalizing each one starts
        // its follower. The followers then share the cap in turn.
        let first = state.next().expect("completion scheduled");
        assert_eq!(first, now + Duration::from_secs(1));
        let completions = state.advance(first);
        assert_eq!(completions.len(), recipients.len());
        assert!(completions.iter().all(|c| c.deliver_at == Some(first)));

        let second = state.next().expect("followers scheduled");
        assert_eq!(second, first + Duration::from_secs(1));
        let completions = state.advance(second);
        assert_eq!(completions.len(), recipients.len());
        assert!(completions.iter().all(|c| c.deliver_at == Some(second)));
        assert!(state.next().is_none());
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5229
    ///
    /// A long queue drains at unlimited rate in one call with constant stack usage.
    #[test]
    fn issue_5229_regression() {
        const QUEUED: usize = 2_000;

        let mut state = State::new();
        let now = SystemTime::UNIX_EPOCH;
        let origin = key(100);
        let recipient = key(101);

        let completions = state.limit(now, &origin, Some(1_000), None);
        assert!(completions.is_empty());

        for _ in 0..=QUEUED {
            let completions = state.enqueue(
                now,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(vec![0u8; 100]),
                Duration::ZERO,
                true,
                false,
            );
            assert!(completions.is_empty());
        }

        // Lifting the cap completes the transfer and then every queued message in turn.
        let completions = state.limit(now, &origin, None, None);
        assert_eq!(completions.len(), QUEUED + 1);
        assert!(completions.iter().all(|c| c.deliver_at == Some(now)));
        assert!(state.next().is_none());
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6061
    ///
    /// A message does not wait to start for the arrival of the one ahead of it. This holds on a
    /// link without a bandwidth limit while another peer has one, and on a link whose limit is
    /// far above its traffic.
    #[test]
    fn issue_6061_regression() {
        let start = SystemTime::UNIX_EPOCH;
        let ms = Duration::from_millis;
        let origin = key(110);
        let recipient = key(111);
        let other = key(112);

        // Another peer is limited. Each message sent on the link arrives after its latency, or
        // with the one ahead of it when that is later.
        let mut state = State::new();
        assert!(state.limit(start, &other, Some(1_000), None).is_empty());
        let mut arrival = start;
        for i in 0..64 {
            let now = start + ms(100 * i);
            let latency = ms(i * 700 % 1_100);
            let completions = state.enqueue(
                now,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(b"x"),
                latency,
                true,
                false,
            );
            arrival = arrival.max(now + latency);
            assert_eq!(completions.len(), 1);
            assert_eq!(completions[0].deliver_at, Some(arrival));
        }
        assert!(state.next().is_none());

        // The sender is limited to 1 KB/s, so each 1-byte message takes 1ms to send. The third
        // message has no latency and arrives with the second. The fourth starts on time and
        // arrives after its own latency.
        let mut state = State::new();
        assert!(state.limit(start, &origin, Some(1_000), None).is_empty());
        let mut completions = Vec::new();
        for (i, latency) in [100, 1_000, 0, 1_000].into_iter().enumerate() {
            let now = start + ms(10 * i as u64);
            completions.extend(state.enqueue(
                now,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(b"x"),
                ms(latency),
                true,
                false,
            ));
        }
        while let Some(next) = state.next() {
            completions.extend(state.advance(next));
        }
        let delivered: Vec<_> = completions.iter().map(|c| c.deliver_at).collect();
        assert_eq!(
            delivered,
            [101, 1_011, 1_011, 1_031].map(|arrival| Some(start + ms(arrival)))
        );
    }

    /// A link holds a bounded backlog of each priority, drops a message that finds its queue
    /// full, and sends priority messages first. Here the sender is limited to 1 B/s and may
    /// hold two messages of each priority.
    #[test]
    fn full_backlog_drops_and_priority_goes_first() {
        let at = |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        let origin = key(150);
        let recipient = key(151);
        let mut state = State::new();
        assert!(state.limit(at(0), &origin, Some(1), None).is_empty());
        state.limit_backlog(&origin, Some(NZUsize!(2)));
        let send = |state: &mut State<_>, now, tag: u8, priority| {
            state.enqueue(
                now,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(vec![tag]),
                Duration::ZERO,
                true,
                priority,
            )
        };

        // The first message starts sending. Of the next four, two wait and two are dropped.
        for tag in 0..5 {
            let completions = send(&mut state, at(0), tag, false);
            let dropped: Vec<_> = completions
                .iter()
                .map(|c| (c.message.as_ref()[0], c.deliver_at))
                .collect();
            if tag < 3 {
                assert!(dropped.is_empty());
            } else {
                assert_eq!(dropped, [(tag, None)]);
            }
        }

        // Priority messages have a queue of their own
        for tag in 5..8 {
            let completions = send(&mut state, at(0), tag, true);
            let dropped: Vec<_> = completions
                .iter()
                .map(|c| (c.message.as_ref()[0], c.deliver_at))
                .collect();
            if tag < 7 {
                assert!(dropped.is_empty());
            } else {
                assert_eq!(dropped, [(tag, None)]);
            }
        }

        // A sender without a backlog limit keeps every message
        let unlimited = key(152);
        assert!(state.limit(at(0), &unlimited, Some(1), None).is_empty());
        for _ in 0..5 {
            let completions = state.enqueue(
                at(0),
                unlimited.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(vec![8]),
                Duration::ZERO,
                true,
                false,
            );
            assert!(completions.is_empty());
        }

        // A lower limit leaves the messages that already wait in place
        state.limit_backlog(&origin, Some(NZUsize!(1)));

        // The priority messages are sent ahead of the two that waited before them
        let mut delivered = Vec::new();
        while let Some(next) = state.next() {
            for completion in state.advance(next) {
                if completion.origin == origin {
                    delivered.push((completion.message.as_ref()[0], completion.deliver_at));
                }
            }
        }
        assert_eq!(
            delivered,
            [(0, 1), (5, 2), (6, 3), (1, 4), (2, 5)].map(|(tag, secs)| (tag, Some(at(secs))))
        );

        // Removing the limit lets every message enqueue without drops
        state.limit_backlog(&origin, None);
        for tag in 0..5 {
            assert!(send(&mut state, at(5), tag, false).is_empty());
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6073
    ///
    /// A call made after a bandwidth event was due settles that event at its own time first.
    /// Here the sender is limited to 1 B/s and nothing advances the scheduler before the call.
    #[test]
    fn issue_6073_regression() {
        let at = |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        let origin = key(140);
        let recipient = key(141);
        let other = key(142);
        let send = |state: &mut State<_>, now, recipient: &ed25519::PublicKey, len| {
            state.enqueue(
                now,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(vec![0u8; len]),
                Duration::ZERO,
                true,
                false,
            )
        };
        let drain = |state: &mut State<_>, mut completions: Vec<Completion<_>>| {
            while let Some(next) = state.next() {
                completions.extend(state.advance(next));
            }
            completions.iter().map(|c| c.deliver_at).collect::<Vec<_>>()
        };

        // Two 1-byte messages queued at 0s finish at 1s and 2s. A limit set at 3s reports both,
        // whether it targets another peer or stops the sender.
        for (peer, egress) in [(&other, None), (&origin, Some(0))] {
            let mut state = State::new();
            assert!(state.limit(at(0), &origin, Some(1), None).is_empty());
            assert!(send(&mut state, at(0), &recipient, 1).is_empty());
            assert!(send(&mut state, at(0), &recipient, 1).is_empty());
            let completions = state.limit(at(3), peer, egress, None);
            let delivered: Vec<_> = completions.iter().map(|c| c.deliver_at).collect();
            assert_eq!(delivered, [Some(at(1)), Some(at(2))]);
            assert!(state.next().is_none());
        }

        // A byte sent at 0s finishes at 1s. A byte sent on the same link at 5s starts then.
        let mut state = State::new();
        assert!(state.limit(at(0), &origin, Some(1), None).is_empty());
        assert!(send(&mut state, at(0), &recipient, 1).is_empty());
        let completions = send(&mut state, at(5), &recipient, 1);
        assert_eq!(drain(&mut state, completions), [Some(at(1)), Some(at(6))]);

        // The same, with two bytes sent to another recipient at 5s
        let mut state = State::new();
        assert!(state.limit(at(0), &origin, Some(1), None).is_empty());
        assert!(send(&mut state, at(0), &recipient, 1).is_empty());
        let completions = send(&mut state, at(5), &other, 2);
        assert_eq!(drain(&mut state, completions), [Some(at(1)), Some(at(7))]);

        // A sender that may hold two waiting messages sends three at 0s. The first finishes at
        // 1s, so a fourth sent at 1s finds room.
        let mut state = State::new();
        assert!(state.limit(at(0), &origin, Some(1), None).is_empty());
        state.limit_backlog(&origin, Some(NZUsize!(2)));
        for _ in 0..3 {
            assert!(send(&mut state, at(0), &recipient, 1).is_empty());
        }
        let completions = send(&mut state, at(1), &recipient, 1);
        assert_eq!(
            drain(&mut state, completions),
            [1, 2, 3, 4].map(|secs| Some(at(secs)))
        );
    }

    /// Disconnecting a pair discards its waiting message and the one being sent, returns their
    /// bandwidth to the sender's other transfer, and forgets the pair's last arrival.
    #[test]
    fn disconnect_discards_unsent_messages() {
        let at = |ms| SystemTime::UNIX_EPOCH + Duration::from_millis(ms);
        let origin = key(180);
        let cut = key(181);
        let kept = key(182);
        let send = |state: &mut State<_>, now, recipient: &ed25519::PublicKey, len, latency| {
            state.enqueue(
                now,
                origin.clone(),
                recipient.clone(),
                CHANNEL,
                IoBuf::from(vec![0u8; len]),
                latency,
                true,
                false,
            )
        };

        // Two 4-byte transfers share the sender's 2 B/s, and a third message waits
        let mut state = State::new();
        assert!(state.limit(at(0), &origin, Some(2), None).is_empty());
        assert!(send(&mut state, at(0), &cut, 4, Duration::ZERO).is_empty());
        assert!(send(&mut state, at(0), &cut, 4, Duration::ZERO).is_empty());
        assert!(send(&mut state, at(0), &kept, 4, Duration::ZERO).is_empty());

        // At 1s each transfer has 3 bytes left. Only the kept one finishes, at the full 2 B/s.
        assert!(state.disconnect(at(1_000), &origin, &cut).is_empty());
        assert_eq!(state.next(), Some(at(2_500)));
        let completions = state.advance(at(2_500));
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].recipient, kept);
        assert_eq!(completions[0].deliver_at, Some(at(2_500)));
        assert!(state.next().is_none());

        // A byte sent to the disconnected pair at 3s has nothing ahead of it
        assert!(send(&mut state, at(3_000), &cut, 1, Duration::ZERO).is_empty());
        assert_eq!(state.next(), Some(at(3_500)));
        assert_eq!(state.advance(at(3_500)).len(), 1);
        assert!(state.next().is_none());

        // A message in flight until 10s does not hold back a message sent after the disconnect
        let mut state = State::new();
        let first = send(&mut state, at(0), &cut, 1, Duration::from_secs(10));
        assert_eq!(first[0].deliver_at, Some(at(10_000)));
        assert!(state.disconnect(at(1_000), &origin, &cut).is_empty());
        let second = send(&mut state, at(2_000), &cut, 1, Duration::ZERO);
        assert_eq!(second[0].deliver_at, Some(at(2_000)));

        // A byte sent at 0s under 1 B/s finishes at 1s, so a disconnect at 2s settles it first
        let mut state = State::new();
        assert!(state.limit(at(0), &origin, Some(1), None).is_empty());
        assert!(send(&mut state, at(0), &cut, 1, Duration::ZERO).is_empty());
        let completions = state.disconnect(at(2_000), &origin, &cut);
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].deliver_at, Some(at(1_000)));
    }

    /// A transfer that would finish after the last instant the clock can hold schedules no
    /// event, and it still completes when its limit is lifted at that instant.
    #[test]
    fn transfer_past_last_instant_completes_on_lift() {
        let end = SystemTime::limit();
        let start = end - Duration::from_secs(1);
        let origin = key(160);
        let recipient = key(161);

        // Two bytes at 1 B/s would finish 1s after the last instant
        let mut state = State::new();
        assert!(state.limit(start, &origin, Some(1), None).is_empty());
        let completions = state.enqueue(
            start,
            origin.clone(),
            recipient,
            CHANNEL,
            IoBuf::from(b"xx"),
            Duration::ZERO,
            true,
            false,
        );
        assert!(completions.is_empty());
        assert!(state.next().is_none());

        // Lifting the limit at the last instant sends the remaining byte
        let completions = state.limit(end, &origin, None, None);
        let delivered: Vec<_> = completions.iter().map(|c| c.deliver_at).collect();
        assert_eq!(delivered, [Some(end)]);
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6063
    ///
    /// A dropped message never arrives, so the message after it still arrives no earlier than
    /// the last one delivered. This holds before any bandwidth limit is set and while another
    /// peer has one.
    #[test]
    fn issue_6063_regression() {
        let start = SystemTime::UNIX_EPOCH;
        let ms = Duration::from_millis;
        let origin = key(120);
        let recipient = key(121);
        let other = key(122);

        for limited in [false, true] {
            let mut state = State::new();
            if limited {
                assert!(state.limit(start, &other, Some(1), Some(1)).is_empty());
            }

            // The first message arrives at 1s, the second is dropped, and the third has no latency
            let sends = [(1_000, true), (0, false), (0, true)];
            let mut completions = Vec::new();
            for (i, (latency, should_deliver)) in sends.into_iter().enumerate() {
                completions.extend(state.enqueue(
                    start + ms(i as u64),
                    origin.clone(),
                    recipient.clone(),
                    CHANNEL,
                    IoBuf::from(b"x"),
                    ms(latency),
                    should_deliver,
                    false,
                ));
            }
            completions.extend(state.advance(start + ms(1_000)));

            let delivered: Vec<_> = completions.iter().map(|c| c.deliver_at).collect();
            assert_eq!(
                delivered,
                [Some(start + ms(1_000)), None, Some(start + ms(1_000))]
            );
        }
    }
}
