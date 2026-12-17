//! Share a node's outstanding proof requests across signing domains.
//!
//! Give every live exchange and parked recovery a clone of the same [Budget].
//! A request ends on resolution, retry, cancellation or lease expiry. Late
//! replies still have to pass the historical verifier. Transport quotas bound
//! traffic independently of the number of outstanding requests.

use commonware_runtime::Clock;
use commonware_utils::{NonZeroDuration, sync::Mutex};
use std::{
    collections::{BTreeSet, VecDeque},
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};

#[derive(Default)]
struct State {
    next: u64,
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
    now: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    limit: NonZeroUsize,
    pub(super) timeout: Duration,
}

impl Budget {
    /// Use a timeout longer than the longest interval between retry polls.
    /// A stalled exchange loses its queued turn and outstanding credit after
    /// this interval, even when it stops polling altogether.
    pub fn new(clock: impl Clock, limit: NonZeroUsize, timeout: NonZeroDuration) -> Self {
        Self {
            state: Arc::default(),
            now: Arc::new(move || clock.current()),
            limit,
            timeout: timeout.get(),
        }
    }

    pub(super) fn lane(&self) -> Lane {
        Lane {
            budget: self.clone(),
            id: self.state.lock().id(),
        }
    }
}

pub(super) struct Lane {
    budget: Budget,
    id: u64,
}

impl Lane {
    // Never wait in the packet loop. Retry polls renew the same FIFO position.
    pub(super) fn acquire(&self) -> Option<Permit> {
        let mut state = self.budget.state.lock();
        let now = (self.budget.now)();
        let expires = now + self.budget.timeout;
        while state.active.first().is_some_and(|(end, _)| *end <= now) {
            state.active.pop_first();
        }
        state.waiting.retain(|(_, end)| *end > now);
        // Reserve one slot per earlier waiter. A slow poller must not
        // prevent other lanes from using the remaining capacity.
        let position = state.waiting.iter().position(|(id, _)| *id == self.id);
        let ahead = position.unwrap_or(state.waiting.len());
        if ahead >= self.budget.limit.get() - state.active.len() {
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
        let key = (expires, state.id());
        state.active.insert(key);
        Some(Permit {
            state: self.budget.state.clone(),
            key,
        })
    }

    pub(super) fn cancel(&self) {
        self.budget
            .state
            .lock()
            .waiting
            .retain(|(id, _)| *id != self.id);
    }
}

impl Drop for Lane {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub(super) struct Permit {
    state: Arc<Mutex<State>>,
    key: (SystemTime, u64),
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.state.lock().active.remove(&self.key);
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
            let live = budget.lane();
            let parked = budget.lane();
            let first = live.acquire().unwrap();
            let second = live.acquire().unwrap();
            assert!(parked.acquire().is_none());
            drop(first);
            drop(second);
            let third = live.acquire().unwrap();
            assert!(live.acquire().is_none());
            let fourth = parked.acquire().unwrap();
            // Neither exchange polls while its request expires.
            context.sleep(timeout.get()).await;
            let fifth = live.acquire().unwrap();
            let sixth = live.acquire().unwrap();
            drop((third, fourth));
            assert!(parked.acquire().is_none());
            drop(parked);
            drop(fifth);
            assert!(live.acquire().is_some());
            drop(sixth);
        });
    }
}
