//! Per-connection rate limiting and metrics for inbound messages.

use commonware_runtime::{
    Clock, RateLimiter, reschedule,
    telemetry::metrics::{CounterFamily, raw::Counter},
};
use std::hash::Hash;

/// Received and rate-limited counters for one inbound message type on one connection.
pub(crate) struct Counters {
    pub(crate) received: Counter,
    pub(crate) limited: Counter,
}

impl Counters {
    pub(crate) fn new<L: Clone + Hash + Eq>(
        received: &CounterFamily<L>,
        limited: &CounterFamily<L>,
        label: &L,
    ) -> Self {
        Self {
            received: received.get_or_create_owned(label),
            limited: limited.get_or_create_owned(label),
        }
    }
}

/// Rate limiter for inbound messages on one connection.
pub(crate) struct Throttle<E: Clock> {
    limiter: RateLimiter<E>,
}

impl<E: Clock> Throttle<E> {
    pub(crate) const fn new(limiter: RateLimiter<E>) -> Self {
        Self { limiter }
    }

    /// Counts a data message as received and waits until the rate limiter admits it. A
    /// message that waits is counted as rate limited.
    pub(crate) async fn receive(&mut self, counters: &Counters) {
        counters.received.inc();
        if self.limiter.check().is_err() {
            counters.limited.inc();
            self.limiter.until_ready().await;
        }
    }

    /// Returns whether the rate limiter has a cell for a control message, and takes the cell.
    ///
    /// An admitted message is not counted. A rejected message is counted as received and as
    /// rate limited, and the task yields once. A read that the buffer of the stream can serve
    /// does not yield, so without this yield a flood of rejected messages could hold the worker.
    pub(crate) async fn admit(&mut self, counters: &Counters) -> bool {
        if self.limiter.check().is_ok() {
            return true;
        }
        counters.received.inc();
        counters.limited.inc();
        reschedule().await;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{
        Quota, Runner as _, Supervisor as _, deterministic, telemetry::metrics::MetricsExt as _,
    };
    use commonware_utils::NZU32;
    use futures::FutureExt as _;
    use std::{pin::pin, time::Duration};

    type Label = [(&'static str, &'static str); 1];
    const LABEL: Label = [("message", "data_0")];

    #[test]
    fn test_receive() {
        deterministic::Runner::default().start(|context| async move {
            let received: CounterFamily<Label> = context.family("received", "received");
            let limited: CounterFamily<Label> = context.family("limited", "limited");
            let counters = Counters::new(&received, &limited, &LABEL);
            let quota = Quota::per_second(NZU32!(1));
            let mut throttle = Throttle::new(RateLimiter::new(quota, context.child("limiter")));
            let count = |family: &CounterFamily<Label>| family.get(&LABEL).unwrap().get();

            // Both series exist at zero before any message
            assert_eq!(count(&received), 0);
            assert_eq!(count(&limited), 0);

            // The first message consumes the burst without waiting
            let start = context.current();
            throttle.receive(&counters).await;
            assert_eq!(context.current(), start);

            // A message over quota is counted and waits for the next cell
            throttle.receive(&counters).await;
            assert_eq!(context.current(), start + Duration::from_secs(1));
            assert_eq!(count(&received), 2);
            assert_eq!(count(&limited), 1);
        });
    }

    #[test]
    fn test_admit() {
        deterministic::Runner::default().start(|context| async move {
            let received: CounterFamily<Label> = context.family("received", "received");
            let limited: CounterFamily<Label> = context.family("limited", "limited");
            let counters = Counters::new(&received, &limited, &LABEL);
            let quota = Quota::per_second(NZU32!(1));
            let mut throttle = Throttle::new(RateLimiter::new(quota, context.child("limiter")));
            let count = |family: &CounterFamily<Label>| family.get(&LABEL).unwrap().get();

            // The first message takes the only cell without a yield and is not counted
            assert_eq!(throttle.admit(&counters).now_or_never(), Some(true));
            assert_eq!(count(&received), 0);
            assert_eq!(count(&limited), 0);

            // The second message is counted and rejected after one yield
            {
                let mut admit = pin!(throttle.admit(&counters));
                assert_eq!(admit.as_mut().now_or_never(), None);
                assert_eq!(count(&received), 1);
                assert_eq!(count(&limited), 1);
                assert_eq!(admit.now_or_never(), Some(false));
            }

            // The next cell admits a message
            context.sleep(Duration::from_secs(1)).await;
            assert_eq!(throttle.admit(&counters).now_or_never(), Some(true));
            assert_eq!(count(&received), 1);
            assert_eq!(count(&limited), 1);
        });
    }

    #[test]
    fn test_receive_flood_admits_quota() {
        deterministic::Runner::default().start(|context| async move {
            let received: CounterFamily<Label> = context.family("received", "received");
            let limited: CounterFamily<Label> = context.family("limited", "limited");
            let counters = Counters::new(&received, &limited, &LABEL);
            let quota = Quota::per_second(NZU32!(1));
            let mut throttle = Throttle::new(RateLimiter::new(quota, context.child("limiter")));

            // Each delayed message takes its own cell, so a flood is admitted one per period
            let start = context.current();
            for i in 0..5 {
                throttle.receive(&counters).await;
                assert_eq!(context.current(), start + Duration::from_secs(i));
            }
            assert_eq!(received.get(&LABEL).unwrap().get(), 5);
            assert_eq!(limited.get(&LABEL).unwrap().get(), 4);
        });
    }
}
