//! Prefer waking a worker that last searched in the caller's last-level cache
//! domain.
//!
//! The host's domains come from [`commonware_parallel::cache_domain_count`]
//! and [`commonware_parallel::current_cache_domain`], which read them once per
//! process. Unknown topology and CPUs outside it keep the ordinary wake order.
//! Workers remain free to migrate. Their publications are relaxed hints that
//! only reorder claims of already published idle bits.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Sentinel for a worker whose CPU has no known domain.
const UNKNOWN: usize = usize::MAX;

#[cfg(test)]
std::thread_local! {
    /// Whether pools this thread creates ignore the host's domains.
    static LOWEST_FIRST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the pools this thread creates from now on ignore the host's domains,
/// so their wakes claim the lowest published worker, for tests that expect a
/// particular worker to be claimed.
#[cfg(test)]
pub fn claim_lowest_first() {
    LOWEST_FIRST.set(true);
}

/// Each worker's last published domain and the workers in each domain.
pub struct Domains {
    /// Each worker's last published domain, or [`UNKNOWN`].
    of: Box<[AtomicUsize]>,
    /// The workers last published in each domain, a bit per worker.
    masks: Box<[AtomicU64]>,
    /// The domain tests report for every caller, in place of its CPU's.
    #[cfg(test)]
    caller: Option<usize>,
    /// Calls of [`Self::near`].
    #[cfg(test)]
    near_calls: AtomicUsize,
}

impl Domains {
    /// The host's domains for `workers` workers, or none when they are
    /// unknown or a single worker leaves no choice. Loom builds use none: the
    /// current CPU comes from the OS, which loom does not control, so it could
    /// differ between replays of a model.
    pub fn new(workers: usize) -> Self {
        #[cfg(test)]
        if LOWEST_FIRST.get() {
            return Self::with_domains(workers, 0);
        }
        let domains = if cfg!(feature = "loom") || workers < 2 {
            0
        } else {
            commonware_parallel::cache_domain_count()
        };
        Self::with_domains(workers, domains)
    }

    /// `domains` domains for `workers` workers, none of them published.
    fn with_domains(workers: usize, domains: usize) -> Self {
        Self {
            of: (0..workers).map(|_| AtomicUsize::new(UNKNOWN)).collect(),
            masks: (0..domains).map(|_| AtomicU64::new(0)).collect(),
            #[cfg(test)]
            caller: None,
            #[cfg(test)]
            near_calls: AtomicUsize::new(0),
        }
    }

    /// The domain of the CPU the calling thread runs on, or `None` when it is
    /// unknown. Without domains, the CPU is not looked up.
    #[inline]
    fn current(&self) -> Option<usize> {
        if self.masks.is_empty() {
            return None;
        }
        #[cfg(test)]
        if self.caller.is_some() {
            return self.caller;
        }
        commonware_parallel::current_cache_domain()
    }

    /// Publish worker `index`'s current domain before it searches or parks.
    #[inline]
    pub fn refresh(&self, index: u32) {
        self.set(index, self.current());
    }

    /// Publish `domain` for worker `index`, treating a domain past the
    /// counted ones as unknown. Only worker `index` writes its own
    /// publication. A reader can see the worker in its old mask, its new one,
    /// both or neither, which only reorders a claim.
    pub(super) fn set(&self, index: u32, domain: Option<usize>) {
        let domain = domain.filter(|&domain| domain < self.masks.len());
        let new = domain.unwrap_or(UNKNOWN);
        let old = self.of[index as usize].load(Ordering::Relaxed);
        if old == new {
            return;
        }
        self.of[index as usize].store(new, Ordering::Relaxed);
        let bit = 1u64 << index;
        if old != UNKNOWN {
            self.masks[old].fetch_and(!bit, Ordering::Relaxed);
        }
        if let Some(domain) = domain {
            self.masks[domain].fetch_or(bit, Ordering::Relaxed);
        }
    }

    /// Workers last seen in the caller's domain, or none when it is unknown.
    #[inline]
    pub fn near(&self) -> u64 {
        #[cfg(test)]
        self.near_calls.fetch_add(1, Ordering::Relaxed);
        self.mask(self.current())
    }

    /// Workers last published in `domain`, or none when it is unknown.
    fn mask(&self, domain: Option<usize>) -> u64 {
        domain
            .and_then(|domain| self.masks.get(domain))
            .map_or(0, |mask| mask.load(Ordering::Relaxed))
    }

    /// Calls of [`Self::near`] so far.
    #[cfg(test)]
    pub fn near_calls(&self) -> usize {
        self.near_calls.load(Ordering::Relaxed)
    }

    /// Two domains for `workers` workers, with every caller in `caller`.
    #[cfg(test)]
    pub fn for_test(workers: usize, caller: usize) -> Self {
        Self {
            caller: Some(caller),
            ..Self::with_domains(workers, 2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A publication moves the worker's bit between domain masks, and an
    /// unknown domain, or one past the counted ones, withdraws it.
    #[test]
    fn test_published_domains_move_a_worker_between_masks() {
        let domains = Domains::with_domains(4, 2);
        domains.set(0, Some(0));
        domains.set(1, Some(0));
        domains.set(2, Some(1));
        assert_eq!(domains.mask(Some(0)), 0b011);
        assert_eq!(domains.mask(Some(1)), 0b100);
        domains.set(1, Some(1));
        domains.set(1, Some(1));
        assert_eq!(domains.mask(Some(0)), 0b001);
        assert_eq!(domains.mask(Some(1)), 0b110);
        domains.set(1, None);
        assert_eq!(domains.mask(Some(1)), 0b100);
        assert_eq!(domains.mask(None), 0);

        // A domain past the counted ones withdraws the worker as unknown.
        domains.set(2, Some(2));
        assert_eq!(domains.mask(Some(1)), 0);
        assert_eq!(domains.mask(Some(2)), 0);
    }

    /// A refresh publishes the worker in the caller's domain, which the
    /// caller's next lookup then prefers.
    #[test]
    fn test_refresh_publishes_the_callers_domain() {
        let domains = Domains::for_test(4, 1);
        domains.refresh(2);
        domains.refresh(3);
        assert_eq!(domains.mask(Some(0)), 0);
        assert_eq!(domains.near(), 0b1100);
        assert_eq!(domains.near_calls(), 1);
    }

    /// Without domains, nothing is published and no worker is preferred.
    #[test]
    fn test_unknown_domains_prefer_no_worker() {
        let domains = Domains::with_domains(4, 0);
        domains.refresh(0);
        domains.set(1, Some(0));
        assert_eq!(domains.mask(Some(0)), 0);
        assert_eq!(domains.near(), 0);
    }
}
