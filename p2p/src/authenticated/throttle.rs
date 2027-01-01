//! Per-connection rate limiting and metrics for inbound messages.

use commonware_runtime::{
    Clock, Quota, RateLimiter,
    telemetry::metrics::{CounterFamily, raw::Counter},
};
use commonware_utils::{NZU32, time::SYSTEM_TIME_PRECISION};
use std::{hash::Hash, time::Duration};

/// Returns the inbound quota for control messages sent once per `interval`.
///
/// A delay can make two messages arrive together. To recover its spare cell, the quota must
/// refill faster than the peer sends.
pub(crate) fn control_quota(interval: Duration) -> Quota {
    let half = (interval / 2).max(SYSTEM_TIME_PRECISION);
    Quota::with_period(half).unwrap().allow_burst(NZU32!(2))
}

/// Rate limiter and counters for one inbound message type on one connection.
pub(crate) struct Throttle<E: Clock> {
    limiter: RateLimiter<E>,
    received: Counter,
    limited: Counter,
}

impl<E: Clock> Throttle<E> {
    pub(crate) fn new<L: Clone + Hash + Eq>(
        limiter: RateLimiter<E>,
        received: &CounterFamily<L>,
        limited: &CounterFamily<L>,
        label: &L,
    ) -> Self {
        Self {
            limiter,
            received: received.get_or_create_owned(label),
            limited: limited.get_or_create_owned(label),
        }
    }

    /// Records a received message and waits until the rate limiter admits it.
    pub(crate) async fn receive(&mut self) {
        admit(&mut self.limiter, &self.received, &self.limited).await;
    }

    /// Like [`Self::receive`], with the caller's counters.
    pub(crate) async fn receive_as(&mut self, received: &Counter, limited: &Counter) {
        admit(&mut self.limiter, received, limited).await;
    }
}

/// Counts a message under `received`. If `limiter` rejects the message, counts it under
/// `limited` and waits until `limiter` admits it.
///
/// The receive loop reads nothing from the connection during the wait. If the loop
/// dropped the message and kept reading, it would still receive every frame of a flood.
/// If it closed the connection, it would disconnect an honest peer whose messages
/// arrive together after a stall.
async fn admit<E: Clock>(limiter: &mut RateLimiter<E>, received: &Counter, limited: &Counter) {
    received.inc();
    if limiter.check().is_ok() {
        return;
    }
    limited.inc();
    limiter.until_ready().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{
        Quota, Runner as _, Supervisor as _, deterministic, telemetry::metrics::MetricsExt as _,
    };
    use commonware_utils::NZU32;
    use std::time::Duration;

    type Label = [(&'static str, &'static str); 1];
    const LABEL: Label = [("message", "data_0")];

    #[test]
    fn test_receive() {
        deterministic::Runner::default().start(|context| async move {
            let received: CounterFamily<Label> = context.family("received", "received");
            let limited: CounterFamily<Label> = context.family("limited", "limited");
            let quota = Quota::per_second(NZU32!(1));
            let limiter = RateLimiter::new(quota, context.child("limiter"));
            let mut throttle = Throttle::new(limiter, &received, &limited, &LABEL);
            let count = |family: &CounterFamily<Label>| family.get(&LABEL).unwrap().get();

            // Both series exist at zero before any message
            assert_eq!(count(&received), 0);
            assert_eq!(count(&limited), 0);

            // The first message consumes the burst without waiting
            let start = context.current();
            throttle.receive().await;
            assert_eq!(context.current(), start);
            assert_eq!(count(&limited), 0);

            // A message over quota is counted and waits for the next cell
            throttle.receive().await;
            assert_eq!(context.current(), start + Duration::from_secs(1));
            assert_eq!(count(&received), 2);
            assert_eq!(count(&limited), 1);
        });
    }

    #[test]
    fn test_receive_flood_admits_quota() {
        deterministic::Runner::default().start(|context| async move {
            let received: CounterFamily<Label> = context.family("received", "received");
            let limited: CounterFamily<Label> = context.family("limited", "limited");
            let quota = Quota::per_second(NZU32!(1));
            let limiter = RateLimiter::new(quota, context.child("limiter"));
            let mut throttle = Throttle::new(limiter, &received, &limited, &LABEL);

            // Each delayed message takes its own cell, so a flood is admitted one per period
            let start = context.current();
            for i in 0..5 {
                throttle.receive().await;
                assert_eq!(context.current(), start + Duration::from_secs(i));
            }
            assert_eq!(received.get(&LABEL).unwrap().get(), 5);
            assert_eq!(limited.get(&LABEL).unwrap().get(), 4);
        });
    }
}
