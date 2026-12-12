//! The pool's queues: the global queue, which any worker takes from, and the
//! shared ends of the workers' run queues, which other workers steal from.
//!
//! [`Global`] owns the queue and the atomic mirror of its length. Its methods
//! store the mirror under the queue's lock. After a successful push, the
//! [pool](super::pool) calls
//! [`Idle::notify_global`](super::idle::Idle::notify_global), or
//! [`Idle::notify_global_n`](super::idle::Idle::notify_global_n) for a pair of
//! spawns, which fences before looking for a published worker to wake. The
//! pool discards what a closed queue refuses or a close takes. A take moves a
//! share, except in the range of runnables a thief offered or a poll exported
//! as a pair of spawns ([`Global::push_offered`]), from which it moves one at
//! a time. See the pool's Global queue section for the protocol.
//!
//! [`Queues`] holds the global queue with the shared end of every worker's run
//! queue, a [`LocalQueue`]. Each worker takes the owner's end of its own, its
//! [`Ready`], when it starts, and only it pushes and pops there. The other
//! workers steal through the shared ends ([`Queues::steal`]), and a parking
//! worker's last look asks [`Queues::has_stealable`]. A pool of one worker gets
//! an exclusive run queue, since it has no thief. [`HALF`] is what an overflow
//! keeps and what a take may fill a run queue to.

use super::{
    queue::{self, CAPACITY},
    task::Runnable,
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

/// A pool worker's run queue as the pool holds it: the shared end that the
/// other workers steal through. The worker takes its [`queue::Owner`] when it
/// starts.
pub type LocalQueue = queue::Queue<Runnable>;

/// One pool worker's run queue, the [`queue::Owner`] of a bounded
/// [`LocalQueue`] in the pool. Only that worker pushes into it and pops from
/// it, and the pool's other workers steal from it.
pub type Ready = queue::Owner<Runnable>;

impl Ready {
    /// Discard every unclaimed runnable at teardown. One under a thief's claim
    /// is left to the thief.
    ///
    /// The task set is closed, so teardown clears each runnable's task or
    /// already has. Releasing these references runs no user code.
    pub fn discard(&mut self) {
        while let Some(runnable) = self.pop() {
            runnable.discard();
        }
    }
}

/// The global queue's contents, guarded by the pool-wide lock.
struct State {
    /// Whether pushes are still accepted. Shutdown clears it, after which a
    /// push hands its runnables back to the caller.
    open: bool,
    /// Runnables waiting for any worker, oldest first.
    runnables: VecDeque<Runnable>,
    /// How many of the oldest runnables were queued before the offered range
    /// (see [`Global::push_offered`]). A take shares out at most these.
    plain: usize,
    /// How many runnables follow those in the offered range, which takes
    /// return one at a time. Every runnable after the range is ordinary.
    offered: usize,
}

impl State {
    /// Account for the removal of the `count` oldest runnables, which a share
    /// never takes across the start of the offered range.
    const fn consume(&mut self, count: usize) {
        if self.plain > 0 {
            self.plain -= count;
        } else {
            self.offered = self.offered.saturating_sub(count);
        }
    }
}

/// The pool's global queue and the mirror of its length, each padded to a cache
/// line of its own, so readers of the mirror do not contend with the lock.
pub struct Global {
    /// The global queue's length, stored under its lock and read without it.
    len: CachePadded<AtomicUsize>,
    /// The global queue.
    state: CachePadded<Mutex<State>>,
}

// On the native 64-bit targets, the mirror and the lock sit on separate cache
// lines.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_pointer_width = "64",
    not(feature = "loom")
))]
const _: () = assert!(mem::offset_of!(Global, len).abs_diff(mem::offset_of!(Global, state)) >= 128);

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
                plain: 0,
                offered: 0,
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

    /// Append `runnables` as [`Self::push`] does, into the offered range, which
    /// takes return one at a time. A worker that offers what it stole uses
    /// this, and so does a poll's second spawn for the pair it exports, since
    /// a share would queue all but one of them in the taker's run queue,
    /// behind a poll that may wait for them, where no other worker could take
    /// a lone one.
    ///
    /// The range starts at the first runnable offered since it was last empty,
    /// so the runnables queued before it keep their ordinary share, and it
    /// ends at the last runnable offered, so ordinary pushes queued between
    /// two offers join it.
    pub fn push_offered<I: Iterator<Item = Runnable>>(&self, runnables: I) -> Result<(), I> {
        let mut queue = self.lock();
        if !queue.open {
            return Err(runnables);
        }
        let before = queue.runnables.len();
        queue.runnables.extend(runnables);
        if queue.runnables.len() > before {
            if queue.offered == 0 {
                queue.plain = before;
            }
            queue.offered = queue.runnables.len() - queue.plain;
        }

        // Under the lock, so the mirror's stores follow the queue's own
        // order.
        self.len.store(queue.runnables.len(), Ordering::Release);
        Ok(())
    }

    /// Take a share of the queue: one runnable more than an even split between
    /// the pool's workers, whose number `workers` returns. Returns the oldest
    /// and queues the rest in `ready`, no more than it has room for and no more
    /// than would fill it to half, so a take into a run queue already half full
    /// returns only the oldest. A share ends before the offered range, and a
    /// take in the range returns only the oldest (see [`Self::push_offered`]).
    /// `workers` is called only once the queue is locked, so the empty path
    /// reads nothing but the mirror.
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

        // A share ends before the offered range, and an offered runnable goes
        // alone, so none waits in a taker's run queue behind another.
        let share = if queue.plain > 0 {
            share.min(queue.plain)
        } else if queue.offered > 0 {
            1
        } else {
            share
        };

        // The caller polls the first runnable next, and the run queue takes the
        // rest. Filling at most its oldest half keeps every taken runnable out
        // of the half an overflow exports and bounds the work under the lock.
        // The room read here only grows before the pushes below.
        let (queued, room) = ready.occupancy();
        let admitted = room.min(HALF.saturating_sub(queued));
        let count = share.min(admitted + 1);
        queue.consume(count);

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

    /// Take only the oldest runnable, for a caller that polls it next and
    /// queues nothing. It counts against the offered range as a take does, so
    /// the range still starts and ends where its runnables are. Returns
    /// `None` if the mirrored length is zero or another take or the close has
    /// emptied the queue before it is locked.
    #[must_use]
    pub fn pop(&self) -> Option<Runnable> {
        if self.is_empty() {
            return None;
        }
        let mut queue = self.lock();
        let runnable = queue.runnables.pop_front();
        if runnable.is_some() {
            queue.consume(1);
        }

        // Under the lock, as a take stores it.
        self.len.store(queue.runnables.len(), Ordering::Release);
        runnable
    }

    /// Refuse later pushes, store a zero length, and return what is queued, all
    /// under one lock, so every runnable is either returned here or handed back
    /// to its pusher.
    pub fn close(&self) -> VecDeque<Runnable> {
        let mut queue = self.lock();
        queue.open = false;
        queue.plain = 0;
        queue.offered = 0;
        self.len.store(0, Ordering::Release);
        mem::take(&mut queue.runnables)
    }
}

/// The global queue and the shared end of every pool worker's run queue.
pub struct Queues {
    /// The global queue and the mirror of its length.
    global: Global,
    /// The shared end of every pool worker's run queue, indexed by worker.
    /// Each worker takes its owner when it starts.
    locals: Box<[LocalQueue]>,
}

impl Queues {
    /// An open, empty global queue and an empty run queue for each of `workers`
    /// workers.
    pub fn new(workers: usize) -> Self {
        // A worker reads another's run queue only to steal from it, and a pool
        // of one worker has no other worker, so its run queue is exclusive.
        let queue = || {
            if workers == 1 {
                LocalQueue::exclusive()
            } else {
                LocalQueue::shared()
            }
        };

        Self {
            global: Global::new(),
            locals: (0..workers).map(|_| queue()).collect(),
        }
    }

    /// The global queue.
    #[inline]
    pub const fn global(&self) -> &Global {
        &self.global
    }

    /// Shared end of worker `index`'s run queue. Panics if the index is outside
    /// the pool.
    #[inline]
    pub fn local(&self, index: u32) -> &LocalQueue {
        &self.locals[index as usize]
    }

    /// Scan every run queue but worker `index`'s once, from `start`, and steal
    /// half of the first backlog found into `ready`. Returns whether a steal
    /// moved any runnable. The caller holds a search count and supplies worker
    /// `index`'s empty run queue, with `start` inside the pool. A pending claim
    /// can leave insufficient room even in an empty destination.
    ///
    /// A lone runnable is taken only if a spawn queued it.
    #[inline]
    pub fn steal(&self, index: u32, start: usize, ready: &mut Ready) -> bool {
        let workers = self.locals.len();
        (0..workers)
            .map(|offset| (start + offset) % workers)
            .filter(|&victim| victim != index as usize)
            .any(|victim| self.locals[victim].steal_into(ready) > 0)
    }

    /// Whether a run queue other than worker `index`'s holds an unclaimed
    /// backlog that a steal would take from. The answer is a snapshot, and
    /// another worker can pop or claim the backlog before a later steal.
    #[inline]
    pub fn has_stealable(&self, index: u32) -> bool {
        self.locals
            .iter()
            .enumerate()
            .any(|(other, queue)| other != index as usize && queue.is_stealable())
    }
}

/// Test-only access to the global queue.
#[cfg(test)]
pub mod tests {
    use super::*;

    impl Global {
        /// Whether the queue has closed.
        pub fn is_closed(&self) -> bool {
            !self.lock().open
        }
    }
}
