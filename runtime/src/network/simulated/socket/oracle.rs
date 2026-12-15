//! Control link behavior and inspect traffic across all hosts in a run.

use super::{Fabric, FabricInner};
use std::{
    mem,
    net::IpAddr,
    sync::Arc,
    task::Waker,
    time::{Duration, SystemTime},
};

/// Errors returned by deterministic network topology operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkError {
    /// A directed link already exists between the two IPs.
    #[error("link already exists")]
    LinkExists,
    /// No explicit directed link exists between the two IPs.
    #[error("link missing")]
    LinkMissing,
}

/// Forwarding behavior for a directed link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Behavior {
    /// Deliver bytes after transmission delay plus latency/jitter.
    #[default]
    Deliver,
    /// Fail active streams and refuse new dials across this link.
    Fail,
    /// Hold dials and buffer sent or in-flight bytes without delivering until changed to
    /// [`Behavior::Deliver`] or failed.
    Blackhole,
}

/// Unidirectional link configuration between two IP addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// Mean one-way propagation latency.
    pub latency: Duration,
    /// Standard deviation of Gaussian jitter added to latency (clamped at zero).
    pub jitter: Duration,
    /// Forwarding behavior on this link.
    pub behavior: Behavior,
}

impl Default for Link {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Link {
    /// Zero-latency, zero-jitter delivering link.
    pub const ZERO: Self = Self {
        latency: Duration::ZERO,
        jitter: Duration::ZERO,
        behavior: Behavior::Deliver,
    };

    /// Creates a delivering link with the given one-way latency and zero jitter.
    pub const fn new(latency: Duration) -> Self {
        Self {
            latency,
            jitter: Duration::ZERO,
            behavior: Behavior::Deliver,
        }
    }

    /// Sets Gaussian jitter standard deviation on this link.
    pub const fn with_jitter(mut self, jitter: Duration) -> Self {
        self.jitter = jitter;
        self
    }

    /// Sets the forwarding behavior on this link.
    pub const fn with_behavior(mut self, behavior: Behavior) -> Self {
        self.behavior = behavior;
        self
    }
}

/// Cumulative counters for deterministic network operations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Statistics {
    /// Total ordered chunks delivered into pipe receive buffers.
    pub deliveries: u64,
    /// Total payload bytes delivered into pipe receive buffers.
    pub bytes: u64,
    /// Refusals and timeouts returned to dialers, plus the first failure of each pipe.
    /// Cancelling a dial or using a revoked network does not count as a refusal.
    pub failures: u64,
    /// Total dials parked and chunks held by `Behavior::Blackhole` links.
    pub blackholes: u64,
}

/// Controller for links, partitions, online status, and bandwidth caps in the deterministic network.
#[derive(Clone)]
pub struct Oracle {
    pub(super) fabric: Arc<Fabric>,
}

impl Oracle {
    fn change<T>(
        &self,
        retired: T,
        apply: impl FnOnce(&mut FabricInner, SystemTime, &mut Vec<Waker>) -> T,
    ) -> T {
        self.fabric.change(|inner, wakers| {
            if inner.runtime.is_none() {
                return retired;
            }
            let now = inner.now();
            apply(inner, now, wakers)
        })
    }

    /// Sets the default link applied to IP pairs that have no explicit link configured.
    ///
    /// The runtime starts with `Some(Link::ZERO)` so unconfigured tests communicate with zero
    /// latency and unlimited bandwidth. Pass `None` to require explicit [`Self::add_link`] calls.
    /// On directions using the default, `None` or [`Behavior::Fail`] cuts open streams and
    /// fails pending dials. Switching from [`Behavior::Blackhole`] to [`Behavior::Deliver`]
    /// resumes held traffic.
    pub fn set_default_link(&self, link: Option<Link>) {
        self.change((), |inner, now, wakers| {
            inner.audit(b"net_set_default_link", |h| {
                h.update([u8::from(link.is_some())]);
                if let Some(l) = link {
                    h.update(l.latency.as_nanos().to_be_bytes());
                    h.update(l.jitter.as_nanos().to_be_bytes());
                    h.update([l.behavior as u8]);
                }
            });

            let previous = mem::replace(&mut inner.default_link, link);
            inner.change_behavior(None, previous, link, now, wakers);
        })
    }

    /// Adds a directed link from `src` to `dst`.
    ///
    /// Overriding the default with [`Behavior::Fail`] cuts open streams in this direction
    /// and fails dials that need it. Overriding [`Behavior::Blackhole`] with
    /// [`Behavior::Deliver`] resumes held traffic.
    ///
    /// Returns [`NetworkError::LinkExists`] if an explicit link already exists for `(src, dst)`.
    /// Returns `Ok(())` as a no-op after the run ends.
    pub fn add_link(&self, src: IpAddr, dst: IpAddr, link: Link) -> Result<(), NetworkError> {
        self.apply_link_change(src, dst, link, false)
    }

    /// Updates an existing directed link from `src` to `dst` in place.
    ///
    /// Preserves active connections and in-flight byte ordering when behavior remains
    /// [`Behavior::Deliver`], wakes held traffic when moving from [`Behavior::Blackhole`] to
    /// [`Behavior::Deliver`], and cuts active pipes on `(src, dst)` when set to [`Behavior::Fail`].
    /// Returns `Ok(())` as a no-op after the run ends.
    pub fn update_link(&self, src: IpAddr, dst: IpAddr, link: Link) -> Result<(), NetworkError> {
        self.apply_link_change(src, dst, link, true)
    }

    fn apply_link_change(
        &self,
        src: IpAddr,
        dst: IpAddr,
        link: Link,
        must_exist: bool,
    ) -> Result<(), NetworkError> {
        self.change(Ok(()), |inner, now, wakers| {
            let label: &'static [u8] = if must_exist {
                b"net_update_link"
            } else {
                b"net_add_link"
            };
            inner.audit(label, |h| {
                h.update(src.to_string().as_bytes());
                h.update(dst.to_string().as_bytes());
                h.update(link.latency.as_nanos().to_be_bytes());
                h.update(link.jitter.as_nanos().to_be_bytes());
                h.update([link.behavior as u8]);
            });

            let exists = inner.links.contains_key(&(src, dst));
            if must_exist && !exists {
                Err(NetworkError::LinkMissing)
            } else if !must_exist && exists {
                Err(NetworkError::LinkExists)
            } else {
                let previous = inner.links.insert((src, dst), link).or(inner.default_link);
                inner.change_behavior(Some((src, dst)), previous, Some(link), now, wakers);
                Ok(())
            }
        })
    }

    /// Removes the directed link from `src` to `dst`, settling events due by `now` first,
    /// cutting active pipes on `(src, dst)`, and discarding undelivered in-flight bytes.
    /// Returns `Ok(())` as a no-op after the run ends.
    pub fn remove_link(&self, src: IpAddr, dst: IpAddr) -> Result<(), NetworkError> {
        self.change(Ok(()), |inner, now, wakers| {
            inner.audit(b"net_remove_link", |h| {
                h.update(src.to_string().as_bytes());
                h.update(dst.to_string().as_bytes());
            });
            let pair = (src, dst);
            let previous = inner.links.remove(&pair).ok_or(NetworkError::LinkMissing)?;
            inner.change_behavior(Some(pair), Some(previous), None, now, wakers);
            Ok(())
        })
    }

    /// Cuts open streams in both directions between `a` and `b` and fails pending dials.
    /// The partition preserves link settings and prevents new connections until [`Self::heal`].
    pub fn partition(&self, a: IpAddr, b: IpAddr) {
        self.change((), |inner, now, wakers| {
            inner.audit(b"net_partition", |h| {
                h.update(a.to_string().as_bytes());
                h.update(b.to_string().as_bytes());
            });
            inner.partitions.insert((a, b));
            inner.partitions.insert((b, a));
            inner.cut_links_where(
                now,
                |_, from, to| (from == a && to == b) || (from == b && to == a),
                wakers,
            );
        })
    }

    /// Removes the partition between `a` and `b` for future dials.
    /// Streams cut by the partition stay closed and failed dials stay failed.
    pub fn heal(&self, a: IpAddr, b: IpAddr) {
        self.change((), |inner, _, _| {
            inner.audit(b"net_heal", |h| {
                h.update(a.to_string().as_bytes());
                h.update(b.to_string().as_bytes());
            });
            inner.partitions.remove(&(a, b));
            inner.partitions.remove(&(b, a));
        })
    }

    /// Sets whether `ip` is reachable on the network. Going offline cuts active pipes and
    /// refuses new dials to or from `ip` while keeping bound listeners intact so going back
    /// online restores reachability without restarting the host.
    pub fn set_online(&self, ip: IpAddr, online: bool) {
        self.change((), |inner, now, wakers| {
            inner.audit(b"net_set_online", |h| {
                h.update(ip.to_string().as_bytes());
                h.update([u8::from(online)]);
            });
            if online {
                inner.offline.remove(&ip);
            } else {
                inner.offline.insert(ip);
                inner.cut_links_where(now, |_, from, to| from == ip || to == ip, wakers);
            }
        })
    }

    /// Configures max-min fair egress and ingress bandwidth caps (bytes/sec) for `ip`.
    ///
    /// Pass `None` to remove a cap. Already-due transfers settle at their own timestamps first.
    pub fn limit_bandwidth(&self, ip: IpAddr, egress: Option<usize>, ingress: Option<usize>) {
        self.change((), |inner, now, wakers| {
            inner.audit(b"net_limit_bandwidth", |h| {
                h.update(ip.to_string().as_bytes());
                h.update([u8::from(egress.is_some())]);
                if let Some(e) = egress {
                    h.update(e.to_be_bytes());
                }
                h.update([u8::from(ingress.is_some())]);
                if let Some(i) = ingress {
                    h.update(i.to_be_bytes());
                }
            });
            inner.scheduler.limit(now, &ip, egress, ingress);
            inner.drive(now, wakers);
        })
    }

    /// Returns a snapshot of cumulative fabric statistics.
    pub fn statistics(&self) -> Statistics {
        self.fabric.inner.lock().stats
    }
}
