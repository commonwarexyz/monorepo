//! Rate and concurrency limits for inbound handshakes.

use commonware_runtime::{
    Clock, KeyedRateLimiter, Metrics, Quota,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use commonware_utils::{
    IpAddrExt,
    concurrency::{self, Reservation},
    net::{Subnet, SubnetMask},
};
use std::{net::IpAddr, num::NonZeroU32};
use tracing::debug;

/// Subnet mask of `/24` for IPv4 and `/48` for IPv6 networks.
const SUBNET_MASK: SubnetMask = SubnetMask::new(24, 48);

/// Interval at which to prune tracked IPs and Subnets.
const CLEANUP_INTERVAL: u32 = 16_384;

/// Limits the rate of inbound handshakes per IP and per subnet, and the number of concurrent
/// handshakes.
pub(crate) struct Limiter<E: Clock> {
    ip_rate_limiter: KeyedRateLimiter<IpAddr, E>,
    subnet_rate_limiter: KeyedRateLimiter<Subnet, E>,
    concurrency_limiter: concurrency::Limiter,
    attempts: u32,
    concurrent_rate_limited: Counter,
    ip_rate_limited: Counter,
    subnet_rate_limited: Counter,
}

impl<E: Clock + Metrics> Limiter<E> {
    /// Creates a limiter that registers its metrics on `context`.
    pub(crate) fn new(
        context: &E,
        max_concurrent_handshakes: NonZeroU32,
        allowed_handshake_rate_per_ip: Quota,
        allowed_handshake_rate_per_subnet: Quota,
    ) -> Self {
        let concurrent_rate_limited = context.counter(
            "handshake_concurrent_rate_limited",
            "number of handshake attempts dropped because maximum concurrent handshakes was reached",
        );
        let ip_rate_limited = context.counter(
            "handshake_ip_rate_limited",
            "number of handshake attempts dropped because an IP exceeded its rate limit",
        );
        let subnet_rate_limited = context.counter(
            "handshake_subnet_rate_limited",
            "number of handshake attempts dropped because a subnet exceeded its rate limit",
        );
        Self {
            ip_rate_limiter: KeyedRateLimiter::new(
                allowed_handshake_rate_per_ip,
                context.child("ip_rate_limiter"),
            ),
            subnet_rate_limiter: KeyedRateLimiter::new(
                allowed_handshake_rate_per_subnet,
                context.child("subnet_rate_limiter"),
            ),
            concurrency_limiter: concurrency::Limiter::new(max_concurrent_handshakes),
            attempts: 0,
            concurrent_rate_limited,
            ip_rate_limited,
            subnet_rate_limited,
        }
    }

    /// Charges the IP quota, then the subnet quota, then tries to reserve a handshake slot.
    ///
    /// Stops at the first rejection and returns `None` without refunding earlier charges, so the
    /// IP quota still limits retries after a subnet or concurrency rejection.
    pub(crate) fn try_acquire(&mut self, ip: IpAddr) -> Option<Reservation> {
        // Cleanup the rate limiters periodically
        if self.attempts > CLEANUP_INTERVAL {
            self.ip_rate_limiter.retain_recent();
            self.subnet_rate_limiter.retain_recent();
            self.attempts = 0;
        }
        self.attempts += 1;

        // Check whether the IP exceeds its rate limit. An attempt over this limit does not
        // charge the subnet, so an IP spends no more of the subnet quota than its own quota.
        if self.ip_rate_limiter.check_key(&ip).is_err() {
            self.ip_rate_limited.inc();
            debug!(?ip, "ip exceeded handshake rate limit");
            return None;
        }

        // Check whether the subnet exceeds its rate limit
        let subnet = ip.subnet(&SUBNET_MASK);
        if self.subnet_rate_limiter.check_key(&subnet).is_err() {
            self.subnet_rate_limited.inc();
            debug!(?ip, "subnet exceeded handshake rate limit");
            return None;
        }

        // Check whether there are too many ongoing handshakes
        let Some(reservation) = self.concurrency_limiter.try_acquire() else {
            self.concurrent_rate_limited.inc();
            debug!(?ip, "maximum concurrent handshakes reached");
            return None;
        };
        Some(reservation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::NZU32;
    use std::{net::Ipv4Addr, time::Duration};

    fn ipv4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// Makes four attempts from one IP and returns the encoded metrics.
    fn check_rate_limits(
        allowed_handshake_rate_per_ip: Quota,
        allowed_handshake_rate_per_subnet: Quota,
    ) -> String {
        deterministic::Runner::default().start(|context| async move {
            let mut limiter = Limiter::new(
                &context,
                NZU32!(8),
                allowed_handshake_rate_per_ip,
                allowed_handshake_rate_per_subnet,
            );
            let ip = ipv4(10, 0, 0, 1);
            assert!(limiter.try_acquire(ip).is_some());
            for _ in 0..3 {
                assert!(limiter.try_acquire(ip).is_none());
            }
            context.encode()
        })
    }

    #[test]
    fn rate_limits_ip() {
        let metrics = check_rate_limits(Quota::per_hour(NZU32!(1)), Quota::per_hour(NZU32!(100)));
        assert!(
            metrics.contains("handshake_ip_rate_limited_total 3"),
            "{metrics}"
        );
        assert!(
            metrics.contains("handshake_subnet_rate_limited_total 0"),
            "{metrics}"
        );
        assert!(
            metrics.contains("handshake_concurrent_rate_limited_total 0"),
            "{metrics}"
        );
    }

    #[test]
    fn rate_limits_subnet() {
        let metrics = check_rate_limits(Quota::per_hour(NZU32!(100)), Quota::per_hour(NZU32!(1)));
        assert!(
            metrics.contains("handshake_ip_rate_limited_total 0"),
            "{metrics}"
        );
        assert!(
            metrics.contains("handshake_subnet_rate_limited_total 3"),
            "{metrics}"
        );
        assert!(
            metrics.contains("handshake_concurrent_rate_limited_total 0"),
            "{metrics}"
        );
    }

    #[test]
    fn counts_only_ip_when_both_quotas_are_exhausted() {
        let metrics = check_rate_limits(Quota::per_hour(NZU32!(1)), Quota::per_hour(NZU32!(1)));
        assert!(
            metrics.contains("handshake_ip_rate_limited_total 3"),
            "{metrics}"
        );
        assert!(
            metrics.contains("handshake_subnet_rate_limited_total 0"),
            "{metrics}"
        );
        assert!(
            metrics.contains("handshake_concurrent_rate_limited_total 0"),
            "{metrics}"
        );
    }

    #[test]
    fn ip_rejection_does_not_charge_subnet() {
        deterministic::Runner::default().start(|context| async move {
            let mut limiter = Limiter::new(
                &context,
                NZU32!(8),
                Quota::per_hour(NZU32!(1)),
                Quota::per_hour(NZU32!(101)),
            );

            // One IP spends its quota and keeps trying
            let flood = ipv4(10, 0, 0, 1);
            assert!(limiter.try_acquire(flood).is_some());
            for _ in 0..99 {
                assert!(limiter.try_acquire(flood).is_none());
            }

            // Each neighbor in the subnet still gets a cell
            for last in 2..=101 {
                assert!(limiter.try_acquire(ipv4(10, 0, 0, last)).is_some());
            }
            assert_eq!(limiter.ip_rate_limited.get(), 99);
            assert_eq!(limiter.subnet_rate_limited.get(), 0);
            assert_eq!(limiter.concurrent_rate_limited.get(), 0);
        });
    }

    #[test]
    fn subnet_rejection_spends_ip_quota() {
        deterministic::Runner::default().start(|context| async move {
            let quota = Quota::per_hour(NZU32!(1));
            let mut limiter = Limiter::new(&context, NZU32!(8), quota, quota);

            // A neighbor is rejected because the subnet quota is already spent
            assert!(limiter.try_acquire(ipv4(10, 0, 0, 1)).is_some());
            let neighbor = ipv4(10, 0, 0, 2);
            assert!(limiter.try_acquire(neighbor).is_none());
            assert_eq!(limiter.subnet_rate_limited.get(), 1);

            // The rejected attempt spent the cell of its IP
            assert!(limiter.try_acquire(neighbor).is_none());
            assert_eq!(limiter.ip_rate_limited.get(), 1);
            assert_eq!(limiter.subnet_rate_limited.get(), 1);
        });
    }

    #[test]
    fn concurrency_rejection_spends_quota() {
        deterministic::Runner::default().start(|context| async move {
            let quota = Quota::per_hour(NZU32!(1));
            let mut limiter = Limiter::new(&context, NZU32!(1), quota, quota);

            // An attempt from another subnet finds the only slot held
            let held = limiter.try_acquire(ipv4(10, 0, 1, 1)).unwrap();
            assert!(limiter.try_acquire(ipv4(10, 0, 2, 1)).is_none());
            assert_eq!(limiter.concurrent_rate_limited.get(), 1);
            drop(held);

            // The rejected attempt used the subnet's only cell
            assert!(limiter.try_acquire(ipv4(10, 0, 2, 2)).is_none());
            assert_eq!(limiter.subnet_rate_limited.get(), 1);

            // The rejected attempt also used the IP's only cell
            assert!(limiter.try_acquire(ipv4(10, 0, 2, 1)).is_none());
            assert_eq!(limiter.ip_rate_limited.get(), 1);
            assert_eq!(limiter.concurrent_rate_limited.get(), 1);
        });
    }

    #[test]
    fn prunes_refilled_keys_after_cleanup_interval() {
        deterministic::Runner::default().start(|context| async move {
            let quota = Quota::per_second(NZU32!(1));
            let mut limiter = Limiter::new(&context, NZU32!(8), quota, quota);
            let first = ipv4(10, 0, 1, 1);
            let second = ipv4(10, 0, 2, 1);

            // The first IP and its subnet refill before the interval ends
            assert!(limiter.try_acquire(first).is_some());
            context.sleep(Duration::from_secs(2)).await;

            // The last attempt of the interval does not prune
            limiter.attempts = CLEANUP_INTERVAL;
            assert!(limiter.try_acquire(second).is_some());
            assert_eq!(limiter.ip_rate_limiter.len(), 2);
            assert_eq!(limiter.subnet_rate_limiter.len(), 2);

            // The next attempt prunes the refilled keys and starts a new interval
            assert!(limiter.try_acquire(second).is_none());
            assert_eq!(limiter.ip_rate_limiter.len(), 1);
            assert_eq!(limiter.subnet_rate_limiter.len(), 1);
            assert_eq!(limiter.attempts, 1);
        });
    }
}
