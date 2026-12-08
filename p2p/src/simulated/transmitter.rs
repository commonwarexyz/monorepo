use super::bandwidth::{self, Flow, Rate};
use crate::Channel;
use commonware_cryptography::PublicKey;
use commonware_runtime::IoBuf;
use commonware_utils::{BigRationalExt, SystemTimeExt, time::SYSTEM_TIME_PRECISION};
use num_rational::BigRational;
use num_traits::Zero;
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    time::{Duration, SystemTime},
};
use tracing::trace;

/// Message that is waiting to be delivered.
#[derive(Clone, Debug)]
pub struct Completion<P: PublicKey> {
    pub origin: P,
    pub recipient: P,
    pub channel: Channel,
    pub message: IoBuf,
    pub deliver_at: Option<SystemTime>,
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
        }
    }

    /// Creates a completion for a dropped message.
    const fn dropped(origin: P, recipient: P, channel: Channel, message: IoBuf) -> Self {
        Self {
            origin,
            recipient,
            channel,
            message,
            deliver_at: None,
        }
    }
}

/// Message that has been buffered and will be delivered later.
#[derive(Clone, Debug)]
struct Buffered {
    channel: Channel,
    message: IoBuf,
    arrival_complete_at: SystemTime,
}

/// Message that is queued to be sent.
#[derive(Clone, Debug)]
struct Queued {
    channel: Channel,
    message: IoBuf,
    latency: Duration,
    should_deliver: bool,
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
    delay: Duration, // from sending a byte to receiving it
    channel: Channel,
    message: IoBuf,
    sequence: Option<u128>, // delivered if some
    remaining: BigRational,
    rate: Rate,
    last_update: SystemTime,
}

/// Deterministic scheduler responsible for simulating link bandwidth and delivery ordering.
///
/// Orchestration overview:
/// - `enqueue` is the public entry point for sending. It records the request, then immediately
///   calls `launch`, which starts a new flow unless the peer pair already has one. When a flow
///   is created, `begin` installs it and invokes `rebalance` so the bandwidth planner can
///   recompute rates.
/// - The runtime drives progression with `next`/`advance`. `next` reports the next bandwidth
///   event. `advance(now)` drains the events due by `now` in time order. For each one,
///   `rebalance` advances active flows and hands the finished ones to `finish`.
/// - `finish` produces `Completion`s (via `stash` + `drain`) and immediately tries to `launch` the
///   next queued message for that peer pair, allowing back-to-back transmissions without waiting
///   for another outer tick. Flows that finish as a result are finalized in the same pass.
pub struct State<P: PublicKey> {
    bandwidth_caps: BTreeMap<P, Bandwidth>,
    next_flow_id: u64,
    assign_sequences: BTreeMap<(P, P), u128>,
    active_flows: BTreeMap<(P, P), u64>,
    all_flows: BTreeMap<u64, Status<P>>,
    queued: BTreeMap<(P, P), VecDeque<Queued>>,
    last_arrival_complete: BTreeMap<(P, P), SystemTime>,
    next_bandwidth_event: Option<SystemTime>,
    expected_sequences: BTreeMap<(P, P), u128>,
    buffered: BTreeMap<(P, P), BTreeMap<u128, Buffered>>,
}

impl<P: PublicKey> State<P> {
    /// Creates a new scheduler.
    pub const fn new() -> Self {
        Self {
            bandwidth_caps: BTreeMap::new(),
            next_flow_id: 0,
            assign_sequences: BTreeMap::new(),
            active_flows: BTreeMap::new(),
            all_flows: BTreeMap::new(),
            queued: BTreeMap::new(),
            last_arrival_complete: BTreeMap::new(),
            next_bandwidth_event: None,
            expected_sequences: BTreeMap::new(),
            buffered: BTreeMap::new(),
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
        self.finish(completed, now)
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

    /// Returns how long a byte sent on the link at `now` takes to be received.
    ///
    /// This is the latency, or the time until the message ahead is fully received when that is
    /// longer. Below, B has less latency than A and is received right after it. C has more and
    /// is received a latency after it is sent. Receiving a message takes as long as sending it.
    ///
    /// ```text
    ///   sender     |==A==|=B=|=C=|
    ///   recipient          |==A==|=B=|     |=C=|
    /// ```
    fn delay(&self, key: &(P, P), now: SystemTime, latency: Duration) -> Duration {
        self.last_arrival_complete
            .get(key)
            .and_then(|arrival| arrival.duration_since(now).ok())
            .map_or(latency, |wait| latency.max(wait))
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
            self.next_bandwidth_event = None;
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
    ) -> Vec<Completion<P>> {
        if self.bandwidth_caps.is_empty() {
            return self.fulfill_unconstrained(
                now,
                origin,
                recipient,
                channel,
                message,
                latency,
                should_deliver,
            );
        }

        let key = (origin.clone(), recipient.clone());
        let entry = Queued {
            channel,
            message,
            latency,
            should_deliver,
        };

        self.queued.entry(key).or_default().push_back(entry);

        let completed = self.launch(origin, recipient, now);
        self.finish(completed, now)
    }

    /// Completes a transmission immediately when no bandwidth constraints are registered.
    #[allow(clippy::too_many_arguments)]
    fn fulfill_unconstrained(
        &mut self,
        now: SystemTime,
        origin: P,
        recipient: P,
        channel: Channel,
        message: IoBuf,
        latency: Duration,
        should_deliver: bool,
    ) -> Vec<Completion<P>> {
        if should_deliver {
            let key = (origin.clone(), recipient.clone());
            let arrival_complete_at = now
                .checked_add(self.delay(&key, now, latency))
                .expect("latency overflow computing arrival completion");
            let sequence = Some(self.increment(&origin, &recipient));
            self.register_completion(
                origin,
                recipient,
                channel,
                message,
                arrival_complete_at,
                sequence,
            )
        } else {
            self.register_completion(origin, recipient, channel, message, now, None)
        }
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
                    delivered: meta.sequence.is_some(),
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

        // Record the next time at which a bandwidth event should fire.
        self.next_bandwidth_event = earliest.map(|duration| now.saturating_add_ext(duration));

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
                delay,
                channel,
                message,
                sequence,
                ..
            } = meta;

            let key = (origin.clone(), recipient.clone());
            self.active_flows.remove(&key);

            let arrival_complete_at = if sequence.is_some() {
                now.checked_add(delay)
                    .expect("latency overflow computing arrival completion")
            } else {
                now
            };

            outcomes.extend(self.register_completion(
                origin.clone(),
                recipient.clone(),
                channel,
                message,
                arrival_complete_at,
                sequence,
            ));

            // Existing flows have already advanced to `now`, and the caps stay fixed here. Any
            // flow finished by this launch must be the new one. Its id exceeds every pending id,
            // so appending preserves finalization order.
            pending.extend(self.launch(origin, recipient, now));
        }

        outcomes
    }

    /// Records the outcome of a transmission, handling sequencing and delivery bookkeeping.
    fn register_completion(
        &mut self,
        origin: P,
        recipient: P,
        channel: Channel,
        message: IoBuf,
        arrival_complete_at: SystemTime,
        sequence: Option<u128>,
    ) -> Vec<Completion<P>> {
        if let Some(seq) = sequence {
            let key = (origin.clone(), recipient.clone());
            self.last_arrival_complete.insert(key, arrival_complete_at);
            let buffered = Buffered {
                channel,
                message,
                arrival_complete_at,
            };
            self.stash(origin, recipient, seq, buffered)
        } else {
            trace!(
                ?origin,
                ?recipient,
                reason = "random link failure",
                "dropping message",
            );
            vec![Completion::dropped(origin, recipient, channel, message)]
        }
    }

    /// Buffers an arrival until preceding transmissions are released.
    fn stash(
        &mut self,
        origin: P,
        recipient: P,
        seq: u128,
        buffered: Buffered,
    ) -> Vec<Completion<P>> {
        let key = (origin, recipient);
        self.buffered
            .entry(key.clone())
            .or_default()
            .insert(seq, buffered);
        self.drain(key)
    }

    /// Emits any pending deliveries for the given pair whose sequence is now in order.
    fn drain(&mut self, key: (P, P)) -> Vec<Completion<P>> {
        let expected_entry = self.expected_sequences.entry(key.clone()).or_insert(0);
        let mut delivered = Vec::new();

        loop {
            let buffered = match self.buffered.entry(key.clone()) {
                Entry::Occupied(mut occ) => occ.get_mut().remove(expected_entry).inspect(|_| {
                    if occ.get().is_empty() {
                        occ.remove();
                    }
                }),
                Entry::Vacant(_) => None,
            };
            let Some(buffered) = buffered else { break };

            delivered.push(Completion::delivered(
                key.0.clone(),
                key.1.clone(),
                buffered.channel,
                buffered.message,
                buffered.arrival_complete_at,
            ));

            *expected_entry += 1;
        }

        delivered
    }

    /// Attempts to start a new flow for the pair, returning the flows that finished in the
    /// rebalance this triggers.
    fn launch(&mut self, origin: P, recipient: P, now: SystemTime) -> Vec<(u64, Status<P>)> {
        let key = (origin.clone(), recipient.clone());
        if self.active_flows.contains_key(&key) {
            return Vec::new();
        }

        // Take the next message, dropping the queue once it is empty
        let Entry::Occupied(mut queue) = self.queued.entry(key.clone()) else {
            return Vec::new();
        };
        let entry = queue.get_mut().pop_front();
        if queue.get().is_empty() {
            queue.remove();
        }
        let Some(entry) = entry else {
            return Vec::new();
        };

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
        let sequence = if deliver {
            Some(self.increment(&origin, &recipient))
        } else {
            None
        };
        let delay = self.delay(&(origin.clone(), recipient.clone()), now, latency);

        self.all_flows.insert(
            flow_id,
            Status {
                origin: origin.clone(),
                recipient: recipient.clone(),
                delay,
                channel,
                message,
                sequence,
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

    /// Returns the next sequence identifier used to preserve FIFO delivery per link.
    fn increment(&mut self, origin: &P, recipient: &P) -> u128 {
        let key = (origin.clone(), recipient.clone());
        let counter = self.assign_sequences.entry(key).or_insert(0);
        let seq = *counter;
        *counter += 1;
        seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519};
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
            Duration::from_secs(1),
            true,
        );
        assert!(completions.is_empty());

        let first_finish = state.next().expect("first completion scheduled");
        assert_eq!(first_finish, now + Duration::from_secs(1));

        let completions = state.advance(first_finish);
        assert_eq!(completions.len(), 1);
        let completion_a = &completions[0];
        assert_eq!(
            completion_a.deliver_at,
            Some(first_finish + Duration::from_secs(1))
        );

        let completions = state.enqueue(
            first_finish,
            origin.clone(),
            recipient,
            CHANNEL,
            make_bytes(2),
            Duration::ZERO,
            true,
        );
        assert!(completions.is_empty());

        let second_finish = state.next().expect("second completion scheduled");
        assert_eq!(second_finish, first_finish + Duration::from_secs(1));

        // The second message has no latency, but it is received after the first, which arrives
        // as the second finishes sending.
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
            completion_a.deliver_at,
            Some(start + Duration::from_millis(2500))
        );
        assert_eq!(
            completion_b.deliver_at,
            Some(start + Duration::from_millis(3500))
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
            );
            assert!(completions.is_empty());
        }

        // Each message starts when the one ahead is sent and is received after it. The first is
        // sent by 3s and arrives 10s later. The others take 1s each to send and to receive.
        for (waiting, megabytes, finish, arrival) in [(2, 3, 3, 13), (1, 1, 4, 14), (0, 1, 5, 15)] {
            assert!(state.active_flows.contains_key(&pair));
            assert_eq!(state.queued.get(&pair).map_or(0, VecDeque::len), waiting);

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
    /// A message does not wait to start for the arrival of the one ahead of it. Here the third
    /// message has no latency and arrives right after the second, and the fourth is sent on time
    /// and arrives after its own latency. This holds on a link without a bandwidth limit while
    /// another peer has one, and on a link whose limit is far above its traffic.
    #[test]
    fn issue_6061_regression() {
        let start = SystemTime::UNIX_EPOCH;
        let ms = Duration::from_millis;
        let origin = key(110);
        let recipient = key(111);
        let other = key(112);

        // A limit of 1 KB/s on the sender adds 1ms to send each 1-byte message
        for (limited, arrivals) in [
            (&other, [100, 1_010, 1_010, 1_030]),
            (&origin, [101, 1_011, 1_012, 1_031]),
        ] {
            let mut state = State::new();
            assert!(state.limit(start, limited, Some(1_000), None).is_empty());

            // Send a message every 10ms
            let mut completions = Vec::new();
            for (i, latency) in [100, 1_000, 0, 1_000].into_iter().enumerate() {
                let now = start + ms(10 * i as u64);
                completions.extend(state.advance(now));
                completions.extend(state.enqueue(
                    now,
                    origin.clone(),
                    recipient.clone(),
                    CHANNEL,
                    IoBuf::from(b"x"),
                    ms(latency),
                    true,
                ));
            }
            while let Some(next) = state.next() {
                completions.extend(state.advance(next));
            }

            let delivered: Vec<_> = completions.iter().map(|c| c.deliver_at).collect();
            assert_eq!(delivered, arrivals.map(|arrival| Some(start + ms(arrival))));
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6063
    ///
    /// A dropped message never arrives, so the message after it still arrives no earlier than
    /// the last one delivered. This holds with and without a bandwidth limit in place.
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
            let mut delivered = Vec::new();
            for (i, (latency, should_deliver)) in sends.into_iter().enumerate() {
                let completions = state.enqueue(
                    start + ms(i as u64),
                    origin.clone(),
                    recipient.clone(),
                    CHANNEL,
                    IoBuf::from(b"x"),
                    ms(latency),
                    should_deliver,
                );
                assert_eq!(completions.len(), 1);
                delivered.push(completions[0].deliver_at);
            }

            assert_eq!(
                delivered,
                [Some(start + ms(1_000)), None, Some(start + ms(1_000))]
            );
        }
    }
}
