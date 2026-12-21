//! Ordered message delivery for simulations driven by any clock and random source.
//!
//! The caller supplies endpoint names, advances time before handling each command and
//! drains the resulting events. Wake at [Network::next_event] when there are no commands.
//! The same scheduler serves deterministic sockets, whose delivery unit is a byte chunk.

use super::scheduler::{Completion, Delivery, Item, Priority, Scheduler};
use crate::IoBuf;
use commonware_utils::Probability;
use rand::Rng;
use rand_distr::{Distribution, StandardNormal};
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    fmt::Debug,
    iter,
    num::NonZeroUsize,
    time::{Duration, SystemTime},
};

/// Settings of one directed link. Each message samples a latency in whole milliseconds
/// and an independent delivery outcome when it enters the link. Delays saturate
/// at `u64::MAX` milliseconds.
#[derive(Clone, Debug)]
pub struct Link {
    /// Mean propagation delay.
    pub latency: Duration,
    /// Standard deviation of the propagation delay.
    pub jitter: Duration,
    /// Probability of delivery. A loss consumes sender bandwidth without adding propagation delay.
    pub success_rate: Probability,
}

impl Link {
    fn sample_latency(&self, rng: &mut impl Rng) -> Duration {
        // Fixed links consume the same draw. Only the signed jitter goes through
        // floating point, so rounding the mean cannot shift the arrival by 1 ms.
        let z: f64 = StandardNormal.sample(rng);
        let offset = (self.jitter.as_nanos() as f64 * z).floor() as i128;
        let nanos = self.latency.as_nanos().saturating_add_signed(offset);
        Duration::from_millis(u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX))
    }
}

/// Transmission precedes propagation. The caller chooses the tag for each message.
pub enum Event<P> {
    /// The link transmitted the message, including messages lost in transit.
    Sent { origin: P, recipient: P, tag: u64 },
    /// The message arrived at its destination.
    Received {
        origin: P,
        recipient: P,
        tag: u64,
        message: IoBuf,
    },
}

/// A network of directed links between endpoints of type `P`.
///
/// ```text
/// send -> waiting by priority -> transmit -> Sent -> propagate -> Received
///                                           |
///                                           +----> lost
/// ```
///
/// Commands take effect at the time supplied to [Self::new] or the last [Self::advance].
/// A link carries one message at a time. Priority only applies while waiting for a busy link.
pub struct Network<P> {
    now: SystemTime,
    links: BTreeMap<(P, P), Link>,
    scheduler: Scheduler<P, IoBuf>,
    sent: VecDeque<Completion<P>>,
}

impl<P: Clone + Ord + Debug> Network<P> {
    /// Start with no links or bandwidth limits.
    pub const fn new(now: SystemTime) -> Self {
        Self {
            now,
            links: BTreeMap::new(),
            scheduler: Scheduler::new(),
            sent: VecDeque::new(),
        }
    }

    /// Insert a new link, returning false if the link already exists.
    pub fn add_link(&mut self, origin: P, recipient: P, link: Link) -> bool {
        let Entry::Vacant(entry) = self.links.entry((origin, recipient)) else {
            return false;
        };
        entry.insert(link);
        true
    }

    /// Change an existing link for subsequent sends. Returns false if the link is missing.
    pub fn update_link(&mut self, origin: P, recipient: P, link: Link) -> bool {
        let Some(current) = self.links.get_mut(&(origin, recipient)) else {
            return false;
        };
        *current = link;
        true
    }

    /// End a link and discard its settings. Returns false if the link is missing.
    pub fn remove_link(&mut self, origin: P, recipient: P) -> bool {
        let key = (origin, recipient);
        if self.links.remove(&key).is_none() {
            return false;
        }
        self.disconnect(&key.0, &key.1);
        true
    }

    /// Drop queued, transmitting and future arrivals in one direction, retaining the settings.
    /// Messages already due remain available through [Self::advance].
    pub fn disconnect(&mut self, origin: &P, recipient: &P) {
        self.scheduler.disconnect(self.now, origin, recipient);
    }

    /// Disconnect matching directions in one bandwidth allocation pass.
    /// Retain the link settings and messages already due, as in [Self::disconnect].
    pub fn disconnect_where(&mut self, predicate: impl Fn(&P, &P) -> bool) {
        self.scheduler.disconnect_where(self.now, predicate);
    }

    /// Set an endpoint's egress and ingress limits in bytes per second. `None` clears a limit.
    pub fn limit_bandwidth(&mut self, endpoint: &P, egress: Option<usize>, ingress: Option<usize>) {
        self.sent
            .extend(self.scheduler.limit(self.now, endpoint, egress, ingress));
    }

    /// Set the waiting capacity per outgoing link and priority. `None` means unlimited.
    pub fn limit_backlog(&mut self, endpoint: &P, messages: Option<NonZeroUsize>) {
        self.scheduler.limit_backlog(endpoint, messages);
    }

    /// Submit one message. Missing links and full waiting queues drop it before transmission.
    pub fn send(
        &mut self,
        rng: &mut impl Rng,
        origin: P,
        recipient: P,
        tag: u64,
        message: IoBuf,
        priority: bool,
    ) {
        let key = (origin, recipient);
        let Some(link) = self.links.get(&key) else {
            return;
        };
        let latency = link.sample_latency(rng);
        let delivery = if link.success_rate.sample(rng) {
            Delivery::Deliver
        } else {
            Delivery::Drop
        };
        let priority = if priority {
            Priority::High
        } else {
            Priority::Low
        };
        self.sent.extend(self.scheduler.enqueue(
            self.now,
            key.0,
            key.1,
            Item {
                tag,
                payload: message,
                latency,
                delivery,
                priority,
            },
        ));
    }

    /// Return the next time to service the network, or `None` if no event is scheduled.
    /// A zero bandwidth limit can leave queued messages waiting for a future limit change.
    pub fn next_event(&self) -> Option<SystemTime> {
        if self.sent.is_empty() {
            self.scheduler.next()
        } else {
            Some(self.now)
        }
    }

    /// Advance the clock and drain transmission reports followed by arrivals in delivery order.
    /// A backwards clock reading leaves the simulated time unchanged. Unconsumed events
    /// remain queued for the next call.
    pub fn advance(&mut self, now: SystemTime) -> impl Iterator<Item = Event<P>> + '_ {
        self.now = self.now.max(now);
        self.sent.extend(self.scheduler.advance(self.now));
        let sent = &mut self.sent;
        let sent = iter::from_fn(move || sent.pop_front()).map(
            |Completion {
                 origin,
                 recipient,
                 tag,
             }| Event::Sent {
                origin,
                recipient,
                tag,
            },
        );
        let scheduler = &mut self.scheduler;
        let now = self.now;
        sent.chain(iter::from_fn(move || {
            let (origin, recipient, tag, message) = scheduler.pop_arrival(now)?;
            Some(Event::Received {
                origin,
                recipient,
                tag,
                message,
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::{NZUsize, TestRng, probability};
    use rstest::rstest;
    use std::time::UNIX_EPOCH;

    fn reliable(latency: Duration) -> Link {
        Link {
            latency,
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        }
    }

    #[test]
    fn updates_only_affect_subsequent_sends() {
        let mut rng = TestRng::new(42);
        let mut net = Network::new(UNIX_EPOCH);
        let delay = Duration::from_secs(1);
        let loss = Link {
            success_rate: probability!(0.0),
            ..reliable(Duration::ZERO)
        };

        // A missing link drops traffic without a transmission report.
        assert!(!net.update_link(1, 2, loss.clone()));
        assert!(!net.remove_link(1, 2));
        net.send(&mut rng, 1, 2, 0, IoBuf::from(b"x"), false);
        assert_eq!(net.next_event(), None);

        // The first message keeps its sampled outcome while waiting for bandwidth.
        assert!(net.add_link(1, 2, reliable(delay)));
        assert!(!net.add_link(1, 2, loss.clone()));
        net.limit_bandwidth(&1, Some(0), None);
        net.send(&mut rng, 1, 2, 1, IoBuf::from(b"x"), false);
        assert!(net.update_link(1, 2, loss));
        net.send(&mut rng, 1, 2, 2, IoBuf::from(b"y"), false);
        assert_eq!(net.next_event(), None);

        // Releasing both reports at once must preserve the unread report and arrival.
        net.limit_bandwidth(&1, None, None);
        assert!(matches!(
            net.advance(UNIX_EPOCH).next(),
            Some(Event::Sent { tag: 1, .. })
        ));
        assert_eq!(net.next_event(), Some(UNIX_EPOCH));
        assert!(matches!(
            net.advance(UNIX_EPOCH).next(),
            Some(Event::Sent { tag: 2, .. })
        ));
        assert_eq!(net.next_event(), Some(UNIX_EPOCH + delay));
        assert!(matches!(
            net.advance(UNIX_EPOCH + delay).next(),
            Some(Event::Received { tag: 1, .. })
        ));
        assert_eq!(net.next_event(), None);
    }

    #[rstest]
    #[case::uncapped(false, UNIX_EPOCH)]
    #[case::limited(true, UNIX_EPOCH + Duration::from_secs(1))]
    fn lost_message_uses_only_sender_bandwidth(#[case] limited: bool, #[case] finish: SystemTime) {
        let mut rng = TestRng::new(42);
        let mut net = Network::new(UNIX_EPOCH);

        // A lost byte needs no receiver bandwidth, even when ingress is zero.
        let link = Link {
            success_rate: probability!(0.0),
            ..reliable(Duration::ZERO)
        };
        assert!(net.add_link(1, 2, link));
        if limited {
            net.limit_bandwidth(&1, Some(1), None);
            net.limit_bandwidth(&2, None, Some(0));
        }
        net.send(&mut rng, 1, 2, 0, IoBuf::from(b"x"), false);

        // Report one transmission at the sender's finish time and no arrival.
        assert_eq!(net.next_event(), Some(finish));
        assert!(matches!(
            &net.advance(finish).collect::<Vec<_>>()[..],
            [Event::Sent { tag: 0, .. }]
        ));
        assert_eq!(net.next_event(), None);
    }

    #[test]
    fn disconnect_keeps_due_messages_and_releases_bandwidth() {
        let mut rng = TestRng::new(42);
        let mut net = Network::new(UNIX_EPOCH);
        let second = Duration::from_secs(1);
        for peer in [2, 3] {
            assert!(net.add_link(1, peer, reliable(second)));
        }

        // At the cut, 1 is due but unread, 2 is propagating, 3 is transmitting and 4 waits.
        net.send(&mut rng, 1, 2, 1, IoBuf::from(b"x"), false);
        let now = UNIX_EPOCH + second;
        let _ = net.advance(now);
        net.send(&mut rng, 1, 2, 2, IoBuf::from(b"x"), false);
        net.limit_bandwidth(&1, Some(1), None);
        for tag in [3, 4] {
            net.send(&mut rng, 1, 2, tag, IoBuf::from(b"x"), false);
        }
        net.send(&mut rng, 1, 3, 5, IoBuf::from(b"y"), false);
        net.disconnect_where(|&from, &to| from == 1 && to == 2);
        assert!(matches!(
            &net.advance(now).collect::<Vec<_>>()[..],
            [
                Event::Sent { tag: 1, .. },
                Event::Sent { tag: 2, .. },
                Event::Received { tag: 1, .. }
            ]
        ));

        // The surviving link gets the full 1 B/s and the disconnected link keeps its settings.
        assert_eq!(net.next_event(), Some(now + second));
        net.send(&mut rng, 1, 2, 6, IoBuf::from(b"z"), false);
        assert!(matches!(
            &net.advance(now + 3 * second).collect::<Vec<_>>()[..],
            [
                Event::Sent { tag: 5, .. },
                Event::Sent { tag: 6, .. },
                Event::Received { tag: 5, .. },
                Event::Received { tag: 6, .. }
            ]
        ));
        assert_eq!(net.next_event(), None);
    }

    #[test]
    fn priority_queues_have_independent_limits() {
        // Block the active item and fill both waiting slots. Only tag 3 overflows.
        let mut rng = TestRng::new(42);
        let mut net = Network::new(UNIX_EPOCH);
        assert!(net.add_link(1, 2, reliable(Duration::ZERO)));
        net.limit_bandwidth(&1, Some(0), None);
        net.limit_backlog(&1, Some(NZUsize!(1)));
        for tag in 1..=4 {
            net.send(&mut rng, 1, 2, tag, IoBuf::from(b"x"), tag == 4);
        }

        // Clearing the backlog cap admits another low priority message behind tag 2.
        net.limit_backlog(&1, None);
        net.send(&mut rng, 1, 2, 5, IoBuf::from(b"x"), false);
        net.limit_bandwidth(&2, None, Some(1));
        net.limit_bandwidth(&1, Some(1), None);
        let received: Vec<_> = net
            .advance(UNIX_EPOCH + Duration::from_secs(4))
            .filter_map(|event| match event {
                Event::Received { tag, .. } => Some(tag),
                Event::Sent { .. } => None,
            })
            .collect();
        assert_eq!(received, [1, 4, 2, 5]);
        assert_eq!(net.next_event(), None);
    }

    #[test]
    fn fixed_latency_preserves_the_millisecond_range() {
        let link = Link {
            latency: Duration::MAX,
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        assert_eq!(
            link.sample_latency(&mut TestRng::new(42)),
            Duration::from_millis(u64::MAX)
        );
    }

    #[test]
    fn tiny_jitter_does_not_round_down_the_mean() {
        let link = Link {
            latency: Duration::from_millis(603_979_776_001),
            jitter: Duration::from_nanos(1),
            success_rate: probability!(1.0),
        };

        // At this magnitude a floating-point nanosecond count rounds the mean
        // down by 64 ns. A positive sub-nanosecond sample stays in the same ms.
        let sample: f64 = StandardNormal.sample(&mut TestRng::new(0));
        assert!((0.0..1.0).contains(&sample));
        assert_eq!(link.sample_latency(&mut TestRng::new(0)), link.latency);
    }

    #[rstest]
    #[case::limit(None)]
    #[case::same_link(Some((2, 1)))]
    #[case::competing_link(Some((3, 2)))]
    fn issue_6073_late_commands_preserve_completion_times(#[case] send: Option<(u8, usize)>) {
        // Fill one active slot and one waiting slot at 1 B/s with 10 s of propagation.
        //
        //   message    sent    arrives
        //      1        1 s      11 s
        //      2        2 s      12 s
        let t = |s| UNIX_EPOCH + Duration::from_secs(s);
        let mut rng = TestRng::new(42);
        let mut net = Network::new(t(0));
        for peer in [2, 3] {
            assert!(net.add_link(
                1,
                peer,
                Link {
                    latency: Duration::from_secs(10),
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                }
            ));
        }
        net.limit_bandwidth(&1, Some(1), None);
        net.limit_backlog(&1, Some(NZUsize!(1)));
        for tag in [1, 2] {
            net.send(&mut rng, 1, 2, tag, IoBuf::from(b"x"), false);
        }

        // Leave the reports unread. The command must see the freed capacity.
        let _ = net.advance(t(5));
        if let Some((peer, size)) = send {
            net.send(&mut rng, 1, peer, 3, IoBuf::from(vec![0; size]), false);
        } else {
            net.limit_bandwidth(&1, Some(0), None);
        }
        assert!(matches!(
            &net.advance(t(5)).collect::<Vec<_>>()[..],
            [Event::Sent { tag: 1, .. }, Event::Sent { tag: 2, .. }]
        ));

        // A new transfer uses the time of the command. The old ones keep their arrival times.
        let mut arrivals = vec![(11, 1), (12, 2)];
        if let Some((_, size)) = send {
            let end = 5 + size as u64;
            assert_eq!(net.next_event(), Some(t(end)));
            assert!(matches!(
                net.advance(t(end)).next(),
                Some(Event::Sent { tag: 3, .. })
            ));
            arrivals.push((end + 10, 3));
        }
        for (at, expected) in arrivals {
            assert_eq!(net.next_event(), Some(t(at)));
            assert!(
                matches!(net.advance(t(at)).next(), Some(Event::Received { tag, .. }) if tag == expected)
            );
        }
        assert_eq!(net.next_event(), None);
    }

    #[rstest]
    #[case(1001)]
    #[case(603_979_776_001)]
    fn a_custom_clock_can_drive_the_network_without_sockets(#[case] millis: u64) {
        let mut rng = TestRng::new(42);
        let mut network = Network::new(UNIX_EPOCH);
        let latency = Duration::from_millis(millis);
        let now = UNIX_EPOCH + latency / 2;
        let link = Link {
            latency,
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        assert!(network.add_link("a", "b", link.clone()));

        // A message midway through propagation has already used the link.
        network.send(&mut rng, "a", "b", 1, IoBuf::from(b"x"), false);
        let events = network.advance(now).collect::<Vec<_>>();
        assert!(matches!(&events[..], [Event::Sent { tag: 1, .. }]));
        assert_eq!(network.next_event(), Some(UNIX_EPOCH + latency));

        // A cut drops that message and its timer. A new link starts empty.
        assert!(network.remove_link("a", "b"));
        assert_eq!(network.next_event(), None);
        assert!(network.add_link(
            "a",
            "b",
            Link {
                latency: Duration::ZERO,
                ..link
            }
        ));
        network.send(&mut rng, "a", "b", 2, IoBuf::from(b"y"), false);
        let events = network.advance(now).collect::<Vec<_>>();
        assert!(matches!(&events[..], [
            Event::Sent { tag: 2, .. },
            Event::Received { origin: "a", recipient: "b", tag: 2, message },
        ] if message.as_ref() == b"y"));
        assert_eq!(network.next_event(), None);

        // A repeated or older reading must neither replay events nor backdate the next send.
        assert!(network.advance(now).next().is_none());
        assert!(network.advance(UNIX_EPOCH).next().is_none());
        network.send(&mut rng, "a", "b", 3, IoBuf::from(b"z"), false);
        assert_eq!(network.next_event(), Some(now));
    }
}
