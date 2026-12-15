//! Deterministic ordered link scheduler with max-min fair bandwidth sharing.
//!
//! Each directed link `(origin, recipient)` transmits one item at a time. Among items waiting
//! for a busy link, high-priority items are sent first, and items arrive in the order the link
//! transmits them.
//!
//! ```text
//!   sender     |==A==|=B=|=C=|
//!   arrives                  A,B           C
//! ```
//!
//! B finishes sending and would overtake A because its latency is shorter, so it arrives with
//! A. C arrives its latency after it finishes sending. A lost item still consumes its turn and
//! sender egress bandwidth, does not charge receiver ingress, and never advances the link's
//! last arrival time.

use super::bandwidth::{self, Flow, Rate};
use bytes::Buf;
use commonware_utils::{BigRationalExt, SystemTimeExt};
use num_rational::BigRational;
use num_traits::Zero;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry},
    fmt::Debug,
    num::NonZeroUsize,
    time::{Duration, SystemTime},
};
use tracing::trace;

/// Queue priority among items waiting for a busy directed link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priority {
    /// Wait behind all high-priority items.
    Low,
    /// Go first when the current transmission finishes.
    High,
}

/// Whether a scheduled item succeeds on the link or is lost after transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Charge both endpoints and queue the payload for arrival.
    Deliver,
    /// Charge only the sender and discard the payload after transmission.
    Drop,
}

/// An item submitted to [`Scheduler::enqueue`].
#[derive(Clone, Debug)]
pub struct Item<M> {
    /// Caller-supplied identifier carried through transmission and arrival.
    pub tag: u64,
    /// The remaining bytes determine the transmission size.
    pub payload: M,
    /// Propagation time after transmission.
    pub latency: Duration,
    /// Whether the payload reaches the receiver.
    pub delivery: Delivery,
    /// Queue to use if the link is busy.
    pub priority: Priority,
}

/// Accounting information available when transmission finishes, before propagation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion<P> {
    /// Sending endpoint.
    pub origin: P,
    /// Intended receiving endpoint, even for a lost item.
    pub recipient: P,
    /// The submitted [Item::tag].
    pub tag: u64,
}

/// A transmitted item that has yet to arrive.
struct Arrival<M> {
    at: SystemTime,
    order: u64,
    tag: u64,
    payload: M,
}

/// Priority-split waiting queue for one directed `(origin, recipient)` link.
struct Backlog<M> {
    high: VecDeque<Item<M>>,
    low: VecDeque<Item<M>>,
}

impl<M> Default for Backlog<M> {
    fn default() -> Self {
        Self {
            high: VecDeque::new(),
            low: VecDeque::new(),
        }
    }
}

/// Bandwidth limits for a node (bytes per second, `None` means unlimited).
#[derive(Clone, Debug)]
struct Bandwidth {
    egress: Option<usize>,
    ingress: Option<usize>,
}

/// Active transmission state for a single in-flight flow.
#[derive(Clone, Debug)]
struct Status<M> {
    /// Break simultaneous completion ties in transmission start order.
    id: u64,
    item: Item<M>,
    /// Bytes still due after the last allocation.
    remaining: BigRational,
    /// Uncapped transfers finish at allocation, so active rates are finite.
    rate: BigRational,
}

type Wave<P, M> = Vec<((P, P), Status<M>)>;

/// Shares bandwidth across directed links and releases messages in transmission order.
///
/// ```text
/// waiting (high, low) -> active -> sent -> arrivals -> recipient
///                                  |
///                                  +----> lost
/// ```
///
/// Use nondecreasing timestamps. Call [Self::advance] before issuing commands
/// at a new time. Drain due arrivals with [Self::pop_arrival] before jumping
/// to [Self::next], which includes the earliest unread arrival.
///
/// Only the head of each arrival queue needs a timer. Followers keep their own propagation
/// times until they reach the head, so canceling a pipe removes the delay due to its bytes.
pub struct Scheduler<P, M> {
    /// Per-node egress and ingress caps in bytes per second.
    bandwidth_caps: BTreeMap<P, Bandwidth>,
    /// Per-origin maximum number of waiting items per priority queue on each directed link.
    backlog_caps: BTreeMap<P, NonZeroUsize>,
    /// Monotonically increasing identifier assigned to each started flow.
    next_flow_id: u64,
    /// At most one item transmits on a directed link.
    active_flows: BTreeMap<(P, P), Status<M>>,
    /// Waiting items per directed pair when a flow is already active on that pair.
    queued: BTreeMap<(P, P), Backlog<M>>,
    arrivals: BTreeMap<(P, P), VecDeque<Arrival<M>>>,
    heads: BTreeSet<(SystemTime, u64, (P, P))>,
    next_order: u64,
    /// All active links have been charged through this instant.
    last_update: SystemTime,
    /// Earliest timestamp at which any finite-rate active flow is expected to finish.
    next_bandwidth_event: Option<SystemTime>,
}

impl<P: Clone + Ord + Debug, M: Buf> Default for Scheduler<P, M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: Clone + Ord + Debug, M: Buf> Scheduler<P, M> {
    /// Creates an empty scheduler with no bandwidth or backlog limits.
    pub const fn new() -> Self {
        Self {
            bandwidth_caps: BTreeMap::new(),
            backlog_caps: BTreeMap::new(),
            next_flow_id: 0,
            active_flows: BTreeMap::new(),
            queued: BTreeMap::new(),
            arrivals: BTreeMap::new(),
            heads: BTreeSet::new(),
            next_order: 0,
            last_update: SystemTime::UNIX_EPOCH,
            next_bandwidth_event: None,
        }
    }

    fn assert_settled(&self, now: SystemTime) {
        debug_assert!(self.next_bandwidth_event.is_none_or(|at| at > now));
    }

    /// Set outbound and inbound limits in bytes per second. Use `None` to
    /// remove a limit. Returns transfers that finish immediately as a result.
    ///
    /// # Panics
    ///
    /// Debug builds panic if a transmission is due at or before `now`. Call
    /// [`Self::advance`] first when moving to a new time.
    pub fn limit(
        &mut self,
        now: SystemTime,
        node: &P,
        egress: Option<usize>,
        ingress: Option<usize>,
    ) -> Vec<Completion<P>> {
        self.assert_settled(now);

        // Update or clear bandwidth limits for the node.
        if egress.is_none() && ingress.is_none() {
            self.bandwidth_caps.remove(node);
        } else {
            self.bandwidth_caps
                .insert(node.clone(), Bandwidth { egress, ingress });
        }

        // Recompute rates across active flows and finalize any that became unlimited.
        let mut completions = Vec::new();
        let completed = self.rebalance(now);
        self.finish(completed, now, &mut completions);
        completions
    }

    /// Sets how many waiting items of each priority a link from `node` may hold before dropping
    /// new ones. Lowering the limit preserves the queue. `None` removes the limit.
    pub fn limit_backlog(&mut self, node: &P, messages: Option<NonZeroUsize>) {
        match messages {
            Some(messages) => self.backlog_caps.insert(node.clone(), messages),
            None => self.backlog_caps.remove(node),
        };
    }

    /// Disconnect one direction. Keep arrivals already due, discard all later traffic
    /// and return the bandwidth to other links.
    ///
    /// # Panics
    ///
    /// May panic if a transmission is due at or before `now`. Call
    /// [`Self::advance`] first when moving to a new time.
    pub fn disconnect(&mut self, now: SystemTime, origin: &P, recipient: &P) {
        self.cut_links(now, [(origin.clone(), recipient.clone())]);
    }

    /// Cancels one pipe without changing the order of surviving sibling traffic.
    /// The fabric drains due arrivals before closing the pipe.
    pub(crate) fn cancel(&mut self, now: SystemTime, origin: &P, recipient: &P, tag: u64) {
        self.assert_settled(now);
        let key = (origin.clone(), recipient.clone());
        if let Some(queue) = self.arrivals.get_mut(&key) {
            let head = queue.front().expect("arrival queue has a head");
            self.heads.remove(&(head.at, head.order, key.clone()));
            queue.retain(|arrival| arrival.tag != tag);
            self.schedule_head(&key, now);
        }

        // Remove matching waiting items from both priority queues while preserving siblings.
        if let Entry::Occupied(mut backlog) = self.queued.entry(key.clone()) {
            let Backlog { high, low } = backlog.get_mut();
            high.retain(|entry| entry.tag != tag);
            low.retain(|entry| entry.tag != tag);
            if high.is_empty() && low.is_empty() {
                backlog.remove();
            }
        }

        let active_matches = self
            .active_flows
            .get(&key)
            .is_some_and(|meta| meta.item.tag == tag);
        if active_matches {
            self.active_flows.remove(&key);

            // A socket follower carries bytes and shares the canceled transfer's
            // caps. It cannot finish at the instant it starts.
            let _ = self.stage_next(origin.clone(), recipient.clone());
            self.redistribute(now);
        }
    }

    /// Ends every directed link matching `predicate` in a single allocation pass.
    pub(crate) fn disconnect_where<F>(&mut self, now: SystemTime, predicate: F)
    where
        F: Fn(&P, &P) -> bool,
    {
        let mut keys: Vec<(P, P)> = self
            .active_flows
            .keys()
            .chain(self.arrivals.keys())
            .filter(|(o, r)| predicate(o, r))
            .cloned()
            .collect();
        keys.sort();
        keys.dedup();

        self.cut_links(now, keys);
    }

    /// A cut returns bandwidth to surviving transfers once, after removing every selected link.
    fn cut_links(&mut self, now: SystemTime, keys: impl IntoIterator<Item = (P, P)>) {
        self.assert_settled(now);
        let mut removed_active = false;
        for key in keys {
            self.queued.remove(&key);
            self.cut_arrivals(&key, now);
            removed_active |= self.active_flows.remove(&key).is_some();
        }
        if removed_active {
            self.redistribute(now);
        }
    }

    /// Returns an iterator over all configured `(node, egress_cap, ingress_cap)` limits.
    pub(crate) fn limits(&self) -> impl Iterator<Item = (&P, Option<usize>, Option<usize>)> {
        self.bandwidth_caps
            .iter()
            .map(|(node, bw)| (node, bw.egress, bw.ingress))
    }

    /// Returns whether `(origin, recipient)` is unconstrained by both egress and ingress caps
    /// for an item with the given delivery outcome.
    fn is_uncapped(&self, origin: &P, recipient: &P, delivery: Delivery) -> bool {
        self.bandwidth_caps
            .get(origin)
            .is_none_or(|cap| cap.egress.is_none())
            && (delivery == Delivery::Drop
                || self
                    .bandwidth_caps
                    .get(recipient)
                    .is_none_or(|cap| cap.ingress.is_none()))
    }

    /// The next time a transmission finishes or an item arrives.
    pub fn next(&self) -> Option<SystemTime> {
        self.next_bandwidth_event
            .into_iter()
            .chain(self.heads.first().map(|h| h.0))
            .min()
    }

    /// Release one due item, maintaining a single timer per nonempty link.
    pub fn pop_arrival(&mut self, now: SystemTime) -> Option<(P, P, u64, M)> {
        if self.heads.first()?.0 > now {
            return None;
        }
        let (_, _, key) = self.heads.pop_first().unwrap();
        let queue = self
            .arrivals
            .get_mut(&key)
            .expect("arrival timer has a queue");
        let arrival = queue.pop_front().expect("arrival queue has a head");
        self.schedule_head(&key, arrival.at);
        Some((key.0, key.1, arrival.tag, arrival.payload))
    }

    /// A follower cannot arrive before its predecessor was delivered or canceled.
    fn schedule_head(&mut self, key: &(P, P), released: SystemTime) {
        let queue = self
            .arrivals
            .get_mut(key)
            .expect("link has an arrival queue");
        if let Some(next) = queue.front_mut() {
            next.at = next.at.max(released);
            self.heads.insert((next.at, next.order, key.clone()));
        } else {
            self.arrivals.remove(key);
        }
    }

    /// Only a prefix can arrive by the cut. A fast follower behind a late head is lost too.
    fn cut_arrivals(&mut self, key: &(P, P), now: SystemTime) {
        let Some(queue) = self.arrivals.get_mut(key) else {
            return;
        };
        let due = queue.iter().take_while(|arrival| arrival.at <= now).count();
        if due == 0 {
            let head = queue.front().expect("arrival queue has a head");
            self.heads.remove(&(head.at, head.order, key.clone()));
            self.arrivals.remove(key);
        } else {
            queue.truncate(due);
        }
    }

    /// Advances the scheduler to `now`, settling every bandwidth event due by `now` at its own
    /// exact timestamp in chronological order.
    pub fn advance(&mut self, now: SystemTime) -> Vec<Completion<P>> {
        let mut completions = Vec::new();
        while let Some(event) = self.next_bandwidth_event.filter(|event| *event <= now) {
            let completed = self.rebalance(event);
            self.finish(completed, event, &mut completions);
        }
        completions
    }

    /// Submit an item and report it only if transmission finishes immediately.
    /// A full waiting queue discards the item without a report.
    ///
    /// # Panics
    ///
    /// May panic if a transmission is due at or before `now`. Call
    /// [`Self::advance`] first when moving to a new time.
    pub fn enqueue(
        &mut self,
        now: SystemTime,
        origin: P,
        recipient: P,
        item: Item<M>,
    ) -> Option<Completion<P>> {
        self.assert_settled(now);

        // Clearing the last cap drains the active and waiting transfers.
        if self.bandwidth_caps.is_empty() {
            debug_assert!(self.active_flows.is_empty() && self.queued.is_empty());
            return Some(self.register_completion(origin, recipient, item, now));
        }

        // An idle link starts the item immediately. Only a busy link needs
        // waiting slots or a choice between priorities.
        let key = (origin.clone(), recipient.clone());
        if !self.active_flows.contains_key(&key) {
            debug_assert!(!self.queued.contains_key(&key));
            if !item.payload.has_remaining() || self.is_uncapped(&origin, &recipient, item.delivery)
            {
                return Some(self.register_completion(origin, recipient, item, now));
            }
            self.start(key, item);
            self.redistribute(now);
            return None;
        }

        let cap = self.backlog_caps.get(&origin).copied();
        let backlog = self.queued.entry(key).or_default();
        let queue = match item.priority {
            Priority::High => &mut backlog.high,
            Priority::Low => &mut backlog.low,
        };
        if cap.is_some_and(|cap| queue.len() >= cap.get()) {
            trace!(
                ?origin,
                ?recipient,
                reason = "full backlog",
                "dropping item"
            );
            return None;
        }
        queue.push_back(item);
        None
    }

    /// Adding a positive, capped transfer or removing a link after settlement
    /// changes rates, but no surviving transfer can finish until time or caps change.
    fn redistribute(&mut self, now: SystemTime) {
        let finished = self.rebalance(now);
        assert!(
            finished.is_empty(),
            "a settled link still had a transfer due"
        );
    }

    /// Accounts for bytes transmitted up to `now`, recomputes fair rates for remaining active
    /// flows, and schedules the next earliest completion event.
    ///
    /// Extract the finished transfers together so [Self::finish] can start their followers
    /// under one bandwidth allocation.
    fn rebalance(&mut self, now: SystemTime) -> Wave<P, M> {
        // New flows start at rate zero and accrue no work before their first allocation.
        let elapsed = now.duration_since(self.last_update).unwrap_or_default();
        self.last_update = now;
        let mut finished: Wave<P, M> = self
            .active_flows
            .extract_if(.., |_, meta| {
                bandwidth::transfer(&meta.rate, elapsed, &mut meta.remaining);
                meta.remaining.is_zero()
            })
            .collect();
        if self.active_flows.is_empty() {
            self.next_bandwidth_event = None;
            return finished;
        }

        // Both traversals use the same directed pairs in key order. Only the
        // second traversal removes flows, after consuming their allocation.
        let active = self
            .active_flows
            .iter()
            .map(|((origin, recipient), meta)| Flow {
                origin,
                recipient,
                delivered: meta.item.delivery == Delivery::Deliver,
            });
        let allocations = bandwidth::allocate(
            active,
            |node| self.bandwidth_caps.get(*node).and_then(|cap| cap.egress),
            |node| self.bandwidth_caps.get(*node).and_then(|cap| cap.ingress),
        );
        debug_assert_eq!(allocations.len(), self.active_flows.len());

        // Complete uncapped flows now and schedule the earliest finite transfer.
        let mut allocations = allocations.into_iter();
        let mut earliest: Option<Duration> = None;
        finished.extend(self.active_flows.extract_if(.., |_, meta| {
            let Rate::Finite(rate) = allocations.next().expect("each active flow has a rate")
            else {
                return true;
            };
            meta.rate = rate;
            if let Some(duration) = bandwidth::duration(&meta.rate, &meta.remaining) {
                earliest = Some(earliest.map_or(duration, |current| current.min(duration)));
            }
            false
        }));

        // Record the next timestamp at which a bandwidth event should fire.
        self.next_bandwidth_event = earliest.and_then(|duration| now.checked_add(duration));
        finished
    }

    /// Finalizes flows that finished at `now` in ascending flow-id order and launches waiting
    /// followers in waves so each wave runs a single `rebalance(now)`.
    fn finish(&mut self, mut wave: Wave<P, M>, now: SystemTime, outcomes: &mut Vec<Completion<P>>) {
        while !wave.is_empty() {
            // Finalize flows finishing in this wave in ascending flow-id (start) order.
            wave.sort_unstable_by_key(|(_, meta)| meta.id);
            let mut staged_any = false;
            for ((origin, recipient), meta) in wave {
                outcomes.push(self.register_completion(
                    origin.clone(),
                    recipient.clone(),
                    meta.item,
                    now,
                ));

                // Stage the next waiting item on this pair without rebalancing yet so all
                // followers freed at `now` share one rational allocation pass.
                if self.stage_next(origin, recipient) {
                    staged_any = true;
                }
            }
            if !staged_any {
                break;
            }
            wave = self.rebalance(now);
        }
    }

    /// Enqueue a successful transmission behind the last surviving arrival on its link.
    fn register_completion(
        &mut self,
        origin: P,
        recipient: P,
        item: Item<M>,
        sent: SystemTime,
    ) -> Completion<P> {
        let tag = item.tag;
        if item.delivery == Delivery::Deliver {
            let key = (origin.clone(), recipient.clone());
            let queue = self.arrivals.entry(key.clone()).or_default();
            let order = self.next_order;
            self.next_order = order.checked_add(1).expect("arrival order overflow");
            let at = sent.saturating_add_ext(item.latency);
            if queue.is_empty() {
                self.heads.insert((at, order, key));
            }
            queue.push_back(Arrival {
                at,
                order,
                tag,
                payload: item.payload,
            });
        }
        Completion {
            origin,
            recipient,
            tag,
        }
    }

    /// Start the next item on an idle link. The caller rebalances after staging the wave.
    fn stage_next(&mut self, origin: P, recipient: P) -> bool {
        let key = (origin, recipient);
        let Entry::Occupied(mut backlog) = self.queued.entry(key.clone()) else {
            return false;
        };
        let Backlog { high, low } = backlog.get_mut();
        let item = high
            .pop_front()
            .or_else(|| low.pop_front())
            .expect("a stored backlog must hold an item");
        if high.is_empty() && low.is_empty() {
            backlog.remove();
        }

        self.start(key, item);
        true
    }

    fn start(&mut self, key: (P, P), item: Item<M>) {
        let flow_id = self.next_flow_id;
        self.next_flow_id = flow_id.checked_add(1).expect("flow ID overflow");
        self.active_flows.insert(
            key,
            Status {
                id: flow_id,
                remaining: BigRational::from_usize(item.payload.remaining()),
                item,
                rate: BigRational::zero(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::NZUsize;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn t(ms: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(ms)
    }

    fn item(tag: u64, size: usize, latency: Duration) -> Item<&'static [u8]> {
        Item {
            tag,
            payload: &[0; 1200][..size],
            latency,
            delivery: Delivery::Deliver,
            priority: Priority::Low,
        }
    }

    fn assert_arrival(scheduler: &mut Scheduler<u8, &[u8]>, at: SystemTime, tag: u64) {
        assert_eq!(scheduler.next(), Some(at));
        assert_eq!(scheduler.pop_arrival(at).unwrap().2, tag);
    }

    #[test]
    fn issue_6061_unlimited_link_not_stalled_after_limit_call() {
        for clear_cap in [false, true] {
            let mut sched = Scheduler::<u8, _>::new();
            sched.limit(t(0), &99, Some(1000), None);
            if clear_cap {
                sched.limit(t(0), &99, None, None);
            }

            let c1 = sched.enqueue(t(0), 1, 2, item(1, 100, Duration::from_millis(500)));
            let c2 = sched.enqueue(t(100), 1, 2, item(2, 100, Duration::from_millis(100)));
            let c3 = sched.enqueue(t(200), 1, 2, item(3, 100, Duration::from_millis(600)));
            assert_eq!([c1, c2, c3].map(|report| report.unwrap().tag), [1, 2, 3]);

            // The queue releases both tied arrivals in submission order.
            assert_eq!(sched.next(), Some(t(500)));
            assert!(sched.pop_arrival(t(499)).is_none());
            assert_eq!(sched.pop_arrival(t(500)), Some((1, 2, 1, &[0; 100][..])));
            assert_eq!(sched.pop_arrival(t(500)), Some((1, 2, 2, &[0; 100][..])));
            assert_eq!(sched.next(), Some(t(800)));
        }

        // Duration::MAX latency saturates cleanly instead of panicking.
        let mut sched = Scheduler::<u8, _>::new();
        let c = sched.enqueue(UNIX_EPOCH, 1, 2, item(1, 1, Duration::MAX));
        assert_eq!(c.unwrap().tag, 1);
        assert_eq!(
            sched.next(),
            Some(UNIX_EPOCH.saturating_add_ext(Duration::MAX))
        );
    }

    #[test]
    fn issue_6063_dropped_item_does_not_move_last_arrival() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(1000), None);

        assert!(
            sched
                .enqueue(t(0), 1, 2, item(1, 1000, Duration::from_secs(5)))
                .is_none()
        );
        assert!(
            sched
                .enqueue(
                    t(0),
                    1,
                    2,
                    Item {
                        delivery: Delivery::Drop,
                        ..item(2, 1, Duration::from_secs(5))
                    },
                )
                .is_none()
        );
        assert!(
            sched
                .enqueue(t(0), 1, 2, item(3, 1000, Duration::ZERO))
                .is_none()
        );

        let mut all = Vec::new();
        while let Some(next) = sched.next_bandwidth_event {
            all.extend(sched.advance(next));
        }
        assert_eq!(all.len(), 3);
        assert_eq!(all.iter().map(|c| c.tag).collect::<Vec<_>>(), [1, 2, 3]);

        // Only two items arrive. The lost middle item contributes no propagation delay.
        assert_arrival(&mut sched, t(6000), 1);
        assert_arrival(&mut sched, t(6000), 3);
        assert!(sched.next().is_none());
    }

    #[test]
    fn issue_6071_disconnect_discards_queued_active_and_resets_arrival() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(1000), None);

        // Seed a completed transmission whose arrival (t=10_100ms) exceeds post-reconnect arrival,
        // so stale propagation state would delay the new connection.
        assert!(
            sched
                .enqueue(t(0), 1, 2, item(0, 100, Duration::from_secs(10)))
                .is_none()
        );
        let seed_done = sched.advance(t(100));
        assert_eq!(seed_done[0].tag, 0);
        assert_eq!(sched.next(), Some(t(10_100)));

        // Start active + queued transfers on 1->2 alongside a competing flow on 1->3.
        assert!(
            sched
                .enqueue(t(100), 1, 2, item(1, 1000, Duration::from_secs(5)))
                .is_none()
        );
        assert!(
            sched
                .enqueue(t(100), 1, 2, item(2, 1000, Duration::from_secs(5)))
                .is_none()
        );
        assert!(
            sched
                .enqueue(t(100), 1, 3, item(10, 1000, Duration::ZERO))
                .is_none()
        );

        // Cutting 1 -> 2 at 600 ms discards items 1 and 2, freeing 1000 B/s for 1 -> 3.
        sched.disconnect(t(600), &1, &2);

        // Flow 10 sent 250B at 500 B/s and has 750B left at 1000 B/s -> finishes at 1350ms.
        assert_eq!(sched.next_bandwidth_event, Some(t(1350)));
        let done = sched.advance(t(1350));
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].tag, 10);
        assert_arrival(&mut sched, t(1350), 10);

        // New item on 1->2 at t=2000ms arrives at 2101ms, not clamped to the cleared 10_100ms.
        assert!(
            sched
                .enqueue(t(2000), 1, 2, item(3, 100, Duration::from_millis(1)))
                .is_none()
        );
        let next = sched.next_bandwidth_event.unwrap();
        assert_eq!(next, t(2100));
        let done = sched.advance(next);
        assert_eq!(done[0].tag, 3);
        assert_arrival(&mut sched, t(2101), 3);
    }

    #[test]
    fn issue_6072_priority_preempts_and_backlog_rejects() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(1000), None);
        sched.limit_backlog(&1, Some(NZUsize!(2)));

        // Active item (not counted in backlog) + 2 low waiting + 3rd low rejected.
        assert!(
            sched
                .enqueue(t(0), 1, 2, item(1, 1000, Duration::ZERO))
                .is_none()
        );
        assert!(
            sched
                .enqueue(t(0), 1, 2, item(2, 1000, Duration::ZERO))
                .is_none()
        );
        assert!(
            sched
                .enqueue(t(0), 1, 2, item(3, 1000, Duration::ZERO))
                .is_none()
        );
        let rej = sched.enqueue(t(0), 1, 2, item(4, 1000, Duration::ZERO));
        assert!(rej.is_none());

        // High priority item fits its separate backlog and is sent ahead of waiting low items.
        assert!(
            sched
                .enqueue(
                    t(100),
                    1,
                    2,
                    Item {
                        priority: Priority::High,
                        ..item(99, 100, Duration::ZERO)
                    },
                )
                .is_none()
        );

        // The fourth low-priority item must never transmit or arrive.
        for (tag, at) in [(1, 1000), (99, 1100), (2, 2100), (3, 3100)] {
            let time = t(at);
            assert_eq!(sched.next(), Some(time));
            let sent = sched.advance(time);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].tag, tag);
            assert_arrival(&mut sched, time, tag);
        }
        assert!(sched.next().is_none());
    }

    #[test]
    fn loopback_item_delivers_and_uses_both_caps() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(1000), Some(500));

        assert!(
            sched
                .enqueue(t(0), 1, 1, item(7, 500, Duration::from_millis(10)))
                .is_none()
        );
        assert_eq!(sched.next_bandwidth_event, Some(t(1000)));
        let done = sched.advance(t(1000));
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].tag, 7);
        assert_arrival(&mut sched, t(1010), 7);
    }

    #[test]
    fn completions_at_one_instant_finish_in_flow_order() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(1000), None);
        for (dst, payload, len) in [(3, 1, 100), (3, 2, 0), (3, 3, 50), (2, 4, 100), (2, 5, 50)] {
            assert!(
                sched
                    .enqueue(t(0), 1, dst, item(payload, len, Duration::ZERO))
                    .is_none()
            );
        }

        // Link 3 started first even though link 2 sorts first. Preserve that order in each wave.
        let done = sched.limit(t(0), &1, None, None);
        let order: Vec<_> = done.iter().map(|c| (c.recipient, c.tag)).collect();
        assert_eq!(order, vec![(3, 1), (2, 4), (3, 2), (2, 5), (3, 3)]);
        assert!(sched.next_bandwidth_event.is_none());
    }

    #[test]
    fn rebalance_returns_finished_flows_without_finalizing() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(1000), None);
        for (dst, payload) in [(2, 1), (3, 2), (2, 3)] {
            assert!(
                sched
                    .enqueue(t(0), 1, dst, item(payload, 100, Duration::ZERO))
                    .is_none()
            );
        }
        let finish = sched.next_bandwidth_event.unwrap();
        assert_eq!(finish, t(200));

        let finished = sched.rebalance(finish);
        assert_eq!(
            finished.iter().map(|(_, meta)| meta.id).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert!(sched.active_flows.is_empty());

        let mut completions = Vec::new();
        sched.finish(finished, finish, &mut completions);
        assert_eq!(completions.len(), 2);
        assert_arrival(&mut sched, finish, 1);
        assert_arrival(&mut sched, finish, 2);
        assert_eq!(sched.next_bandwidth_event, Some(t(300)));
    }

    #[test]
    fn followers_launched_at_finish_complete_together() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(3000), None);
        for dst in [2u8, 3, 4] {
            assert!(
                sched
                    .enqueue(t(0), 1, dst, item(u64::from(dst), 1000, Duration::ZERO))
                    .is_none()
            );
            assert!(
                sched
                    .enqueue(
                        t(0),
                        1,
                        dst,
                        item(u64::from(dst) + 10, 1000, Duration::ZERO)
                    )
                    .is_none()
            );
        }
        assert_eq!(sched.next_bandwidth_event, Some(t(1000)));
        let first = sched.advance(t(1000));
        assert_eq!(first.len(), 3);
        assert_eq!(sched.next_bandwidth_event, Some(t(2000)));
        let second = sched.advance(t(2000));
        assert_eq!(second.len(), 3);
        assert!(sched.next_bandwidth_event.is_none());
    }

    #[test]
    fn carry_accumulates_across_rebalances_and_refresh_rebalances_active_flow() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(3), None);
        assert!(
            sched
                .enqueue(t(0), 1, 2, item(1, 1, Duration::ZERO))
                .is_none()
        );

        // Mid-flight limit change at 100ms (0.3B sent, 0.7B remaining) to 7 B/s -> +100ms = 200ms.
        assert!(sched.limit(t(100), &1, Some(7), None).is_empty());
        assert_eq!(sched.next_bandwidth_event, Some(t(200)));
        let done = sched.advance(t(200));
        assert_eq!(done.len(), 1);
        assert_arrival(&mut sched, t(200), 1);
    }

    #[test]
    fn equal_split_and_advancing_past_or_before_events() {
        // At 2000 B/s, a 100 ms head start moves 200 bytes. Both transfers
        // have 1000 bytes left when they first divide the capacity equally.
        for (join_ms, first_size) in [(0, 1000), (100, 1200)] {
            let mut sched = Scheduler::<u8, _>::new();
            sched.limit(t(0), &1, Some(2000), None);
            assert!(
                sched
                    .enqueue(t(0), 1, 2, item(1, first_size, Duration::ZERO))
                    .is_none()
            );
            assert!(
                sched
                    .enqueue(t(join_ms), 1, 3, item(2, 1000, Duration::ZERO))
                    .is_none()
            );
            let finish = t(join_ms + 1000);
            assert_eq!(sched.next_bandwidth_event, Some(finish));

            // Advancing past the event preserves both completion times.
            assert!(sched.advance(t(500)).is_empty());
            let done = sched.advance(t(50_000));
            assert_eq!(done.len(), 2);
            assert_arrival(&mut sched, finish, 1);
            assert_arrival(&mut sched, finish, 2);
            assert!(sched.advance(t(60_000)).is_empty());
        }
    }

    #[test]
    fn issue_5229_regression_large_backlog_drains_when_cap_lifts() {
        let mut sched = Scheduler::<u8, _>::new();
        sched.limit(t(0), &1, Some(0), None);
        for i in 0..2000u64 {
            assert!(
                sched
                    .enqueue(t(0), 1, 2, item(i, 10, Duration::ZERO))
                    .is_none()
            );
        }
        let done = sched.limit(t(100), &1, None, None);
        assert_eq!(done.len(), 2000);
        for (i, c) in done.iter().enumerate() {
            assert_eq!(c.tag, i as u64);
            assert_arrival(&mut sched, t(100), i as u64);
        }
        assert!(sched.next_bandwidth_event.is_none());
    }

    #[test]
    fn cancel_and_disconnect_preserve_unaffected_flows() {
        let mut sched = Scheduler::new();
        let t0 = t(0);
        let _ = sched.limit(t0, &1u32, Some(100), None);
        assert_eq!(
            sched.limits().collect::<Vec<_>>(),
            vec![(&1u32, Some(100), None)]
        );

        let _ = sched.enqueue(t0, 1u32, 2u32, item(1, 100, Duration::ZERO));
        let _ = sched.enqueue(t0, 1u32, 2u32, item(2, 100, Duration::ZERO));
        let _ = sched.enqueue(t0, 1u32, 3u32, item(3, 100, Duration::ZERO));

        // Cancel the active item and start its waiting follower.
        sched.cancel(t0, &1, &2, 1);

        // Disconnecting (1, 3) gives the follower on (1, 2) the full 100 B/s.
        sched.disconnect_where(t0, |o, r| *o == 1 && *r == 3);
        assert_eq!(sched.next_bandwidth_event, Some(t(1000)));
        let done = sched.advance(t(1000));
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].tag, 2);
        assert!(sched.next_bandwidth_event.is_none());
    }
}
