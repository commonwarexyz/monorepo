//! Share a node's outstanding proof requests across signing domains.
//!
//! Give every live exchange and parked recovery a clone of the same [Budget].
//! A request ends on resolution, retry, cancellation or lease expiry. Late
//! replies still have to pass the historical verifier. Transport quotas bound
//! traffic independently of the number of outstanding requests.

use commonware_macros::select;
use commonware_runtime::Clock;
use commonware_utils::{NonZeroDuration, channel::watch, sync::Mutex};
use std::{
    collections::{BTreeSet, VecDeque},
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};

#[derive(Default)]
struct State {
    next: u64,
    latest: Option<SystemTime>,
    active: BTreeSet<(SystemTime, u64)>,
    waiting: VecDeque<(u64, SystemTime)>,
}

impl State {
    const fn id(&mut self) -> u64 {
        self.next = self.next.checked_add(1).expect("request id overflow");
        self.next
    }
}

/// A shared cap on outstanding requests. Each exchange queues at most one turn.
#[derive(Clone)]
pub struct Budget {
    state: Arc<Mutex<State>>,
    released: watch::Sender<()>,
    now: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    limit: NonZeroUsize,
    pub(super) timeout: Duration,
}

impl Budget {
    /// Use a timeout longer than the longest interval between retry polls.
    /// Queued turns and outstanding credit expire when the runtime clock reaches
    /// their deadlines. A backward clock adjustment can delay expiry.
    ///
    /// # Panics
    ///
    /// Panics if the clock cannot represent the configured deadline.
    pub fn new(clock: impl Clock, limit: NonZeroUsize, timeout: NonZeroDuration) -> Self {
        clock
            .current()
            .checked_add(timeout.get())
            .expect("lease deadline overflow");
        Self {
            state: Arc::default(),
            released: watch::channel(()).0,
            now: Arc::new(move || clock.current()),
            limit,
            timeout: timeout.get(),
        }
    }

    pub(super) fn lane(&self) -> Lane {
        Lane {
            budget: self.clone(),
            id: self.state.lock().id(),
            queued: false,
        }
    }
}

pub(super) struct Lane {
    budget: Budget,
    id: u64,
    pub(super) queued: bool,
}

impl Lane {
    // Never wait in the packet loop. Retry polls renew the same FIFO position.
    pub(super) fn acquire(&mut self, reserve: bool) -> Option<Permit> {
        let mut state = self.budget.state.lock();
        let now = (self.budget.now)();
        let now = state.latest.map_or(now, |previous| previous.max(now));
        state.latest = Some(now);
        let expires = now
            .checked_add(self.budget.timeout)
            .expect("lease deadline overflow");
        while state.active.first().is_some_and(|(end, _)| *end <= now) {
            state.active.pop_first();
        }
        state.waiting.retain(|(_, end)| *end > now);
        // Reserve one slot per earlier waiter. A slow poller must not
        // prevent other lanes from using the remaining capacity.
        let position = state.waiting.iter().position(|(id, _)| *id == self.id);
        let ahead = position.unwrap_or(state.waiting.len());
        if ahead >= self.budget.limit.get() - state.active.len() {
            // An exchange that already sent a request has had its turn.
            if !reserve {
                return None;
            }
            self.queued = true;
            if let Some(index) = position {
                state.waiting[index].1 = expires;
            } else {
                state.waiting.push_back((self.id, expires));
            }
            return None;
        }
        if let Some(index) = position {
            state.waiting.remove(index);
        }
        self.queued = false;
        let key = (expires, state.id());
        state.active.insert(key);
        Some(Permit {
            budget: self.budget.clone(),
            key,
        })
    }

    pub(super) async fn wait(&mut self, clock: &impl Clock) -> Permit {
        // Subscribe before checking capacity so a concurrent release cannot be lost.
        let mut released = self.budget.released.subscribe();
        loop {
            if let Some(permit) = self.acquire(true) {
                return permit;
            }
            let poll = (self.budget.timeout / 2).max(Duration::from_nanos(1));
            select! {
                _ = released.changed() => {},
                _ = clock.sleep(poll) => {},
            }
        }
    }

    pub(super) fn cancel(&mut self) {
        if self.queued {
            self.queued = false;
            self.budget
                .state
                .lock()
                .waiting
                .retain(|(id, _)| *id != self.id);
            let _ = self.budget.released.send(());
        }
    }
}

impl Drop for Lane {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub(super) struct Permit {
    budget: Budget,
    key: (SystemTime, u64),
}

impl Permit {
    pub(super) fn expired(&self) -> bool {
        (self.budget.now)() >= self.key.0 || !self.budget.state.lock().active.contains(&self.key)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if self.budget.state.lock().active.remove(&self.key) {
            let _ = self.budget.released.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic::Runner};
    use commonware_utils::{NZDuration, NZUsize};

    #[test]
    fn stalled_waiters_reserve_only_one_turn_and_expired_permits_cannot_release_new_work() {
        Runner::default().start(|context| async move {
            let timeout = NZDuration!(Duration::from_secs(1));
            let budget = Budget::new(context.child("budget"), NZUsize!(2), timeout);
            let mut live = budget.lane();
            let mut parked = budget.lane();
            let first = live.acquire(true).unwrap();
            let second = live.acquire(true).unwrap();
            assert!(parked.acquire(true).is_none());
            drop(first);
            drop(second);
            let third = live.acquire(true).unwrap();
            assert!(live.acquire(false).is_none());
            let fourth = parked.acquire(true).unwrap();
            // Neither exchange polls while its request expires.
            context.sleep(timeout.get()).await;
            assert!(third.expired());
            let fifth = live.acquire(true).unwrap();
            let sixth = live.acquire(true).unwrap();
            drop((third, fourth));
            assert!(parked.acquire(true).is_none());
            drop(parked);
            drop(fifth);
            assert!(live.acquire(true).is_some());
            drop(sixth);
        });
    }

    #[test]
    fn parked_recovery_wakes_on_release_and_cancellation() {
        Runner::default().start(|context| async move {
            let budget = Budget::new(
                context.child("budget"),
                NZUsize!(1),
                NZDuration!(Duration::from_secs(2)),
            );
            let mut live = budget.lane();
            let mut parked = budget.lane();
            let held = live.acquire(true).unwrap();
            assert!(live.acquire(false).is_none());
            let start = context.current();
            let mut wait = std::pin::pin!(parked.wait(&context));
            assert!(futures::poll!(&mut wait).is_pending());
            drop(held);
            assert!(live.acquire(true).is_none());
            let acquired = wait.await;
            let mut next = budget.lane();
            let mut wait = std::pin::pin!(next.wait(&context));
            assert!(futures::poll!(&mut wait).is_pending());
            drop(acquired);
            assert!(futures::poll!(&mut wait).is_pending());
            live.cancel();
            let _permit = wait.await;
            assert!(context.current().duration_since(start).unwrap() < Duration::from_secs(1));
        });
    }
}
