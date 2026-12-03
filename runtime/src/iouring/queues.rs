//! The pool's global queue, which any worker takes from.
//!
//! [`Global`] owns the queue and the atomic mirror of its length, so every
//! store of the mirror is one of its methods, made under the queue's lock. It
//! neither wakes workers nor decides where a runnable goes: the
//! [pool](super::pool) fences and wakes after a push and discards what a
//! closed queue refuses or a close takes. See the pool's documentation of the
//! global queue for the protocol.

use super::{
    queue::CAPACITY,
    task::{Ready, Runnable},
};
use crossbeam_utils::CachePadded;
use std::{collections::VecDeque, mem};

cfg_if::cfg_if! {
    if #[cfg(feature = "loom")] {
        use loom::sync::{
            Mutex, MutexGuard,
            atomic::{AtomicUsize, Ordering},
        };
    } else {
        use commonware_utils::sync::{Mutex, MutexGuard};
        use std::sync::atomic::{AtomicUsize, Ordering};
    }
}

/// Half a run queue: what an overflow keeps and what a take may fill one to.
pub const HALF: usize = CAPACITY / 2;

/// The global queue's contents, guarded by the pool-wide lock.
struct State {
    /// Whether pushes are still accepted. Shutdown clears it, after which a
    /// push hands its runnables back to the caller.
    open: bool,
    /// Runnables waiting for any worker, oldest first.
    runnables: VecDeque<Runnable>,
}

/// The pool's global queue and the mirror of its length, each padded to a
/// cache line of its own, so readers of the mirror do not contend with the
/// lock.
pub struct Global {
    /// The global queue's length, stored under its lock and read without it.
    len: CachePadded<AtomicUsize>,
    /// The global queue.
    state: CachePadded<Mutex<State>>,
}

// On the native 64-bit targets, the mirror and the lock each fill a cache
// line of their own.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_pointer_width = "64",
    not(feature = "loom")
))]
const _: () = {
    assert!(mem::size_of::<Global>() == 256);
    assert!(mem::offset_of!(Global, len).abs_diff(mem::offset_of!(Global, state)) == 128);
};

impl Global {
    /// An open, empty global queue.
    // Loom's atomics have no const constructor.
    #[allow(clippy::missing_const_for_fn)]
    pub fn new() -> Self {
        Self {
            len: CachePadded::new(AtomicUsize::new(0)),
            state: CachePadded::new(Mutex::new(State {
                open: true,
                runnables: VecDeque::new(),
            })),
        }
    }

    /// Lock the global queue.
    fn lock(&self) -> MutexGuard<'_, State> {
        // Loom's mutex reports poisoning, the standard build's does not.
        cfg_if::cfg_if! {
            if #[cfg(feature = "loom")] {
                let queue = self.state.lock().unwrap();
            } else {
                let queue = self.state.lock();
            }
        }
        queue
    }

    /// Whether the mirrored length is zero, read without the lock.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len.load(Ordering::Acquire) == 0
    }

    /// Append `runnables` under one lock and store the new length before
    /// unlocking. Once the queue has closed, returns them untouched for the
    /// caller to discard after the lock is released.
    pub fn push<I: Iterator<Item = Runnable>>(&self, runnables: I) -> Result<(), I> {
        let mut queue = self.lock();
        if !queue.open {
            return Err(runnables);
        }
        queue.runnables.extend(runnables);

        // Under the lock, so the mirror's stores follow the queue's own
        // order.
        self.len.store(queue.runnables.len(), Ordering::Release);
        Ok(())
    }

    /// Take a share of the queue: one runnable more than an even split between
    /// the pool's workers, whose number `workers` returns. Returns the oldest
    /// and queues the rest in `ready`, no more than it has room for and no more
    /// than would fill it to half, so a take into a run queue already half full
    /// returns only the oldest. `workers` is called only once the queue is
    /// locked, so the empty path reads nothing but the mirror.
    ///
    /// The caller owns `ready` for a worker in this pool and must poll or
    /// discard the returned runnable. Returns `None` if the mirrored length
    /// is zero or another take or the close has emptied the queue before it
    /// is locked.
    #[must_use]
    pub fn take(&self, ready: &mut Ready, workers: impl FnOnce() -> usize) -> Option<Runnable> {
        // The queue is usually empty, so the mirrored length answers that
        // without the lock.
        if self.is_empty() {
            return None;
        }
        let mut queue = self.lock();

        // One more than an even split, so a lone runnable still moves and a
        // burst spreads over the workers that look. Another take may have
        // emptied the queue since the check above, so the share never exceeds
        // what is left.
        let len = queue.runnables.len();
        let share = (len / workers() + 1).min(len);

        // The caller polls the first runnable next, and the run queue takes the
        // rest. Filling at most its oldest half keeps every taken runnable out
        // of the half an overflow exports and bounds the work under the lock.
        // The room read here only grows before the pushes below.
        let admitted = ready.room().min(HALF.saturating_sub(ready.len()));
        let count = share.min(admitted + 1);

        // The rest join the tail of the run queue, behind the work already
        // there, published with one tail store before the length below, so a
        // worker that reads that length also sees them.
        let mut taken = queue.runnables.drain(..count);
        let first = taken.next();
        ready.push_batch(taken);

        // Store the new length before unlocking, so the mirror's stores follow
        // the queue's own order and a stale length never overwrites a newer
        // one.
        self.len.store(queue.runnables.len(), Ordering::Release);
        first
    }

    /// Refuse later pushes, store a zero length, and return what is queued,
    /// all under one lock, so every runnable is either returned here or handed
    /// back to its pusher.
    pub fn close(&self) -> VecDeque<Runnable> {
        let mut queue = self.lock();
        queue.open = false;
        self.len.store(0, Ordering::Release);
        mem::take(&mut queue.runnables)
    }
}

/// Test-only access to the global queue.
#[cfg(test)]
pub mod tests {
    use super::*;

    impl Global {
        /// Take the oldest runnable.
        pub fn pop(&self) -> Option<Runnable> {
            if self.is_empty() {
                return None;
            }
            let mut queue = self.lock();
            let runnable = queue.runnables.pop_front();
            self.len.store(queue.runnables.len(), Ordering::Release);
            runnable
        }

        /// Whether the queue has closed.
        pub fn is_closed(&self) -> bool {
            !self.lock().open
        }
    }
}
