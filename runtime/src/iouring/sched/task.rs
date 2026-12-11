//! Single-allocation tasks that double as their wakers.
//!
//! A spawned task is one [`Cell`]: a type-erased [`Header`], the concrete
//! future, and a trailer with the task's [`Links`] in the runner's task set.
//! The header holds the task's [`State`], a vtable for the erased future, the
//! pool that runs the task, and the identity of the set that retains it. A
//! [`Task`] holds a thin pointer to that header. A task's [`Waker`] carries the
//! same pointer as its data, alongside the waker vtable. Each owning `Task` or
//! `Waker` counts one reference, so cloning either counts another. A wake by
//! reference of the innermost polled task on its polling thread goes to that
//! thread's record (see [`Polling`]). Other wakes consult the task's atomic
//! state and push to a queue when they publish a [`Runnable`].
//!
//! # Lifecycle
//!
//! A [`Runnable`] is the reference that entitles its holder to poll the task
//! once. It waits in a pool worker's run queue or in the pool's global queue,
//! and a task has at most one. Only a runnable polls or schedules its task, so
//! a cloned [`Task`] cannot manufacture queued work. A wake publishes a
//! runnable only when the task is idle, so duplicate wakes coalesce. A wake
//! during a poll publishes nothing. The wake is recorded in the state, or on
//! the polling thread for an innermost poll's wake by reference of its own task
//! (see [`Polling`]). A poll that returns pending with a recorded wake hands
//! its runnable back unless teardown has cleared the task. Its worker offers
//! the runnable at the tail of its run queue. Completion is terminal, and later
//! wakes publish nothing.
//!
//! Lifecycle transitions, with reference counts omitted:
//!
//! ```text
//! Wakes through the state, from any thread (`notify_by_ref`,
//! `notify_by_value`):
//!   Idle              -> Queued       publishes a runnable
//!   Running           -> Notified     a pending poll requeues its runnable
//!   Queued, Notified  -> unchanged    coalesced, still a releasing exchange
//!   Complete          -> unchanged    ignored
//!
//! A wake by reference that finds its own task in the polling thread's
//! record (`Polling::wake`):
//!   Running, Notified -> unchanged    recorded on the thread, no exchange
//!
//! The poller, holding the runnable:
//!   Queued            -> Running      `start_poll`
//!   Running           -> Idle         `finish_pending`, no wake arrived
//!   Running           -> Queued       `finish_pending`, only the poll woke it
//!   Notified          -> Queued       `finish_pending`, the runnable is reused
//!   Running, Notified -> Complete     `complete`, then the future drops
//!
//! Teardown, through `clear`:
//!   Idle, Queued      -> Complete     the caller drops the future
//!   Running, Notified -> + CANCELLED  even a pending poll ends in `complete`
//! ```
//!
//! # Ownership
//!
//! Every runnable, cloned waker, and task set entry holds one reference,
//! counted in the state word above the lifecycle bits. Transitions that create
//! or consume a reference change the count in the same exchange: a wake by
//! reference that publishes counts the runnable's, a wake by value hands its
//! reference to the runnable it publishes or releases it, and a poll that ends
//! idle releases its runnable's. The waker passed to a poll borrows its
//! runnable's.
//!
//! The runner's [`Tasks`] set retains every registered task so teardown can
//! drop its future, and completion removes it on whichever thread finishes the
//! task. A future is dropped in place when its task completes or is cleared,
//! and freeing a cell whose future is still present panics, so releasing a
//! reference runs no user code. A stale waker keeps the cell's allocation, not
//! its future, alive.
//!
//! A wake decides where a task is first queued, not where it runs. A wake that
//! publishes a runnable queues it on the waking worker when that worker belongs
//! to the task's pool and is not closing. Otherwise it pushes the runnable into
//! the pool's global queue, where any worker can take it. A wake during a poll
//! leaves the requeue to the poller, on the poller's worker. A new task's first
//! runnable stays on a spawning worker that meets the same condition and either
//! is its pool's only worker or has nothing else queued, for the first spawn of
//! a poll or one outside any poll. A poll's second spawn takes the first back
//! if it is still queued alone and pushes both into the global queue, and the
//! poll's later spawns go there too (see [`Pool::place`]). A runnable queued on
//! a worker can still move before it runs. An overflow of that worker's run
//! queue can send it to the global queue, and another worker can steal it.

use super::{
    local::Local,
    pool::{Origin, Placed, Pool},
    sync::UnsafeCell,
    tasks::{Links, Tasks},
};
use crate::iouring::panics::Panics;
use crossbeam_utils::CachePadded;
use std::{
    cell,
    future::Future,
    marker::PhantomData,
    mem::{self, ManuallyDrop},
    num::NonZeroU64,
    ops::Deref,
    pin::Pin,
    ptr::{self, NonNull},
    sync::Weak,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    thread,
};

cfg_if::cfg_if! {
    if #[cfg(feature = "loom")] {
        use loom::sync::atomic::{AtomicUsize, Ordering, fence};
    } else {
        use std::sync::atomic::{AtomicUsize, Ordering, fence};
    }
}

// Loom's key gives each modeled thread its own record. The standard one would
// show every modeled thread the same record, since loom runs them all on one
// thread.
cfg_if::cfg_if! {
    if #[cfg(feature = "loom")] {
        loom::thread_local! {
            /// The task this thread is polling, whether that poll has woken its
            /// own task by reference, and what it has spawned.
            static POLLING: Polling = Polling::new();
        }
    } else {
        thread_local! {
            /// The task this thread is polling, whether that poll has woken its
            /// own task by reference, and what it has spawned.
            static POLLING: Polling = const { Polling::new() };
        }
    }
}

/// A thread's record of the task it is polling, through which that poll wakes
/// its own task without an exchange on the task's state.
///
/// [`Runnable::poll`] installs this record for the innermost poll attempt on
/// the thread. Only that thread reads and writes it. A wake by reference that
/// finds its own task here sets [`SELF_WAKE`]. The lifecycle stays `RUNNING`
/// or `NOTIFIED`, depending on whether a wake through the state came first. If
/// the poll returns pending and teardown has not cleared the task,
/// [`State::finish_pending`] hands back the runnable as it does for a wake
/// through the state. Completion discards the flag. Every other state
/// transition treats `RUNNING` and `NOTIFIED` alike.
///
/// Wakes by value, wakes from another thread, and wakes of tasks other than the
/// one in the record go through the state. This includes a wake of the outer
/// task while a nested poll holds the record.
///
/// The record also tracks the spawns of the poll that placement can keep on a
/// pool worker (see [`Pool::place`]). The pinned root's poll installs a record
/// of its own through [`with_root_poll`], with no task, so its spawns are
/// tracked as well. Starting a record clears both, with no run queue access.
///
/// The record covers the future's poll, destructors that run inside it, and
/// destruction of a panic payload caught at the poll boundary. [`Restore`]
/// restores the previous record on return or unwind, before the runtime
/// completes the task and drops its future. A wake from that last drop goes
/// through the state and finds the task complete.
///
/// The exchange that ends the poll publishes its writes to the next poll and to
/// a teardown that claims the task afterwards. This includes all writes before
/// a recorded wake.
///
/// The recorded wake itself provides no synchronization during the poll. By
/// itself it cannot publish the poll's writes to another thread's wake or
/// teardown clear. It acquires no writes from a concurrent wake, clear or
/// reference release. For example, a poll can still miss a racing abort after
/// waking itself. If the task runs again, the next poll acquires the abort's
/// publication through the state.
pub(super) struct Polling {
    /// Header of the task whose poll is running on this thread, null for the
    /// pinned root's poll or no poll.
    task: cell::Cell<*const Header>,
    /// The poll's [`SELF_WAKE`], [`ROOT_POLL`], [`LONE_SPAWN`] and
    /// [`BURST_SPAWN`] flags.
    flags: cell::Cell<u8>,
}

/// The poll woke its own task by reference.
const SELF_WAKE: u8 = 1 << 0;
/// The record belongs to the pinned root's poll, which has no task.
const ROOT_POLL: u8 = 1 << 1;
/// The poll's first spawn was queued alone and marked in the worker's run
/// queue, so the poll's next spawn tries to take it back. A thief may have
/// taken it, or a wake may have queued another runnable beside it, since.
/// [`Owner::pop_lone_marked`] finds either, since only the worker pushes into
/// its run queue, no push of the poll but the first is marked, and every
/// later tail store clears the mark.
///
/// [`Owner::pop_lone_marked`]: super::queue::Owner::pop_lone_marked
const LONE_SPAWN: u8 = 1 << 2;
/// The poll has spawned, and its next spawn goes to the global queue alone.
const BURST_SPAWN: u8 = 1 << 3;
/// Both spawn flags. At most one of them is set.
const SPAWN_MASK: u8 = LONE_SPAWN | BURST_SPAWN;

/// What the poll that delivers a spawn on a pool worker spawned before it.
pub(super) enum SpawnPlacement {
    /// No task or root poll runs on this thread.
    OutsidePoll,
    /// This is the poll's first spawn.
    First,
    /// The poll's first spawn was queued alone and marked in the run queue
    /// and may still be there.
    Lone,
    /// Anything else: the poll's next spawns go to the global queue alone.
    Burst,
}

/// Poll the pinned root through `poll` under a fresh record, which tracks
/// the root's spawns as a task poll's record tracks its task's.
pub fn with_root_poll<T>(poll: impl FnOnce() -> T) -> T {
    let _polling = Polling::replace(ptr::null(), ROOT_POLL);
    poll()
}

impl Polling {
    /// The record of a thread that polls no task.
    const fn new() -> Self {
        Self {
            task: cell::Cell::new(ptr::null()),
            flags: cell::Cell::new(0),
        }
    }

    /// Record that this thread starts polling `task`. The result holds the
    /// record this one replaces and puts it back when dropped, which ends this
    /// poll's record. [`Restore::leave`] ends it for a poll that returned.
    #[inline]
    fn enter(task: NonNull<Header>) -> Restore {
        Self::replace(task.as_ptr(), 0)
    }

    /// Start a record for a poll of `task`, null for the pinned root, with
    /// `flags`, as [`Self::enter`] does.
    #[inline]
    fn replace(task: *const Header, flags: u8) -> Restore {
        POLLING.with(|polling| Restore {
            task: polling.task.replace(task),
            flags: polling.flags.replace(flags),
        })
    }

    /// Return what the current poll spawned before this spawn, and record that
    /// it has spawned, so that its next spawn goes to the global queue unless
    /// [`Self::remember_spawn_candidate`] follows.
    pub(super) fn take_spawn_placement() -> SpawnPlacement {
        POLLING
            .try_with(|polling| {
                let flags = polling.flags.get();
                if flags & ROOT_POLL == 0 && polling.task.get().is_null() {
                    return SpawnPlacement::OutsidePoll;
                }
                if flags & BURST_SPAWN != 0 {
                    return SpawnPlacement::Burst;
                }

                polling.flags.set((flags & !SPAWN_MASK) | BURST_SPAWN);
                if flags & LONE_SPAWN != 0 {
                    SpawnPlacement::Lone
                } else {
                    SpawnPlacement::First
                }
            })
            .unwrap_or(SpawnPlacement::OutsidePoll)
    }

    /// Record that the current poll's first spawn, as
    /// [`Self::take_spawn_placement`] found it, is queued alone and marked in
    /// the run queue, for the poll's next spawn to take back.
    pub(super) fn remember_spawn_candidate() {
        let _ = POLLING.try_with(|polling| {
            let flags = polling.flags.get();
            if flags & BURST_SPAWN != 0 {
                polling.flags.set((flags & !SPAWN_MASK) | LONE_SPAWN);
            }
        });
    }

    /// Record a wake of `task` if this thread is polling it. Returns whether it
    /// did, in which case the poll requeues its runnable if it returns pending
    /// and teardown has not cleared the task.
    #[inline]
    fn wake(task: NonNull<Header>) -> bool {
        // An escaped waker can run from a thread-local destructor after the
        // last poll. The native record is then empty. Loom may also have
        // destroyed the record, which leaves no poll to mark.
        POLLING
            .try_with(|polling| {
                let polled = ptr::eq(polling.task.get(), task.as_ptr());
                if polled {
                    polling.flags.set(polling.flags.get() | SELF_WAKE);
                }
                polled
            })
            .unwrap_or(false)
    }
}

/// The record that a poll's [`Polling::enter`] replaced, put back when this is
/// dropped.
///
/// The drop runs when the poll returns, through [`Self::leave`], and when it
/// unwinds. Native builds contain a poll's panic inside the poll, but loom
/// builds let every panic through [`Panics::contain`], and an unwinding poll
/// must not leave its record, or its flag, to the poll it was nested in or to
/// the next one on its thread.
#[must_use = "the poll's record ends when the guard drops"]
struct Restore {
    /// Header in the replaced record, null if the thread polled no task.
    task: *const Header,
    /// Flags in the replaced record.
    flags: u8,
}

impl Restore {
    /// End the record of a poll that returned, restoring the record it
    /// replaced. Returns whether the poll woke its own task by reference on
    /// this thread.
    #[inline]
    fn leave(self) -> bool {
        // Dropping `self` afterwards restores the replaced record.
        POLLING.with(|polling| polling.flags.get() & SELF_WAKE != 0)
    }
}

impl Drop for Restore {
    #[inline]
    fn drop(&mut self) {
        // This also runs while a poll unwinds, where a second panic would
        // abort, so a record that is gone, which has nothing to restore, is
        // passed over.
        let _ = POLLING.try_with(|polling| {
            polling.task.set(self.task);
            polling.flags.set(self.flags);
        });
    }
}

/// Pending without a runnable. The next wake publishes one.
const IDLE: usize = 0;
/// No poll is running, and the task's runnable waits to poll it. Discarding
/// that runnable leaves the task queued until `clear`.
const QUEUED: usize = 1;
/// The runnable's holder is polling the future.
const RUNNING: usize = 2;
/// Polling, and a wake arrived during the poll, so a pending poll requeues its
/// runnable.
const NOTIFIED: usize = 3;
/// Terminal. The future is gone or being dropped, and wakes are ignored.
const COMPLETE: usize = 4;
/// Mask of the lifecycle values above.
const LIFECYCLE: usize = 0b111;
/// Teardown asked the running poller to drop the future when its poll ends.
const CANCELLED: usize = 0b1000;
/// One reference. The low byte holds the lifecycle and flags, and the bits
/// above it count references.
const REF_ONE: usize = 1 << 8;
/// Mask of the reference count.
const REFS: usize = !(REF_ONE - 1);

/// Next step for a poller whose poll returned pending.
///
/// `finish_pending` has already made the state and reference changes, so each
/// variant is only what remains for the poller.
enum AfterPending {
    /// Nothing. No wake arrived and the task went idle. The exchange released
    /// the polled runnable's reference, so the poller forgets the runnable.
    Done,
    /// Queue the polled runnable again. A wake arrived during the poll and
    /// published nothing, so the runnable stays valid for the next poll,
    /// keeping its reference.
    Requeue,
    /// Complete the task and drop its future. Teardown cleared the task during
    /// the poll and left the future to the poller.
    Complete,
}

/// Next step for a waker that gave up its reference.
///
/// `notify_by_value` has already handed the reference to a new runnable or
/// released it.
enum AfterWake {
    /// Schedule the new runnable. The task was idle, and the waker's reference
    /// is now the runnable's.
    Schedule,
    /// Nothing. The task was queued, running, or complete. The exchange
    /// released the waker's reference, and others remain.
    Done,
    /// Free the cell. The exchange released the waker's reference, and it was
    /// the last.
    Dealloc,
}

/// Scheduling state and reference count of one task, in one word.
///
/// The low three bits hold the lifecycle, the next one the `CANCELLED` flag,
/// and the bits from `REF_ONE` up the reference count. Each lifecycle
/// transition is a compare-exchange loop over the whole word, retried while
/// references come and go, so a lifecycle change and the reference change it
/// implies land together.
///
/// A runnable owns the right to poll while the lifecycle is `QUEUED`. Polling
/// moves to `RUNNING`, a concurrent wake moves to `NOTIFIED` without a second
/// runnable, and the poller requeues its runnable only after observing pending.
/// A wake by reference that the poll makes of its own task on its own thread is
/// recorded there instead (see [`Polling`]) and leaves the lifecycle alone, so
/// a pending poll that only woke itself requeues from `RUNNING`, through
/// [`Self::finish_pending`]. `COMPLETE` is terminal.
///
/// Lifecycle transitions exchange with acquire-release ordering. Writes before
/// a wake through the state are visible to the poll it causes. A sleep's poll
/// that skips its timers' lock relies on this for the wake by value that ends a
/// sleep (see [`super::timers`]). The exchange that ends a poll publishes its
/// writes to the next poll and to a teardown that claims the task afterwards.
/// This also publishes the writes before a wake recorded on the polling thread
/// (see [`Polling`]).
struct State(
    /// Lifecycle, cancellation flag, and counted references packed into one word.
    AtomicUsize,
);

impl State {
    /// State of a new task whose first poll is queued, holding two references:
    /// its first runnable's and the one its task set takes over.
    // Loom's atomics have no const constructor.
    #[allow(clippy::missing_const_for_fn)]
    fn new() -> Self {
        Self(AtomicUsize::new(QUEUED | (2 * REF_ONE)))
    }

    /// `state` with its lifecycle replaced by `lifecycle`, keeping the flags
    /// and the reference count.
    #[inline]
    const fn with_lifecycle(state: usize, lifecycle: usize) -> usize {
        (state & !LIFECYCLE) | lifecycle
    }

    /// Count one more reference.
    ///
    /// Like `Arc`, the process aborts before the count can wrap, which takes a
    /// leak of about `isize::MAX / REF_ONE` references.
    fn retain(&self) {
        // The new reference is made from one the caller holds, which keeps
        // the cell alive, so the increment needs no ordering.
        if self.0.fetch_add(REF_ONE, Ordering::Relaxed) > isize::MAX as usize {
            std::process::abort();
        }
    }

    /// Release one reference, returning whether it was the last.
    ///
    /// The caller that releases the last reference acquires before freeing
    /// the cell, so every earlier holder's writes happen before the free.
    fn release(&self) -> bool {
        self.0.fetch_sub(REF_ONE, Ordering::Release) & REFS == REF_ONE
    }

    /// Record a wake that keeps its reference, as `Waker::wake_by_ref` does.
    /// Returns whether the caller must schedule a runnable, whose reference the
    /// exchange counted.
    #[inline]
    fn notify_by_ref(&self) -> bool {
        let mut state = self.0.load(Ordering::Acquire);
        loop {
            let (next, publish) = match state & LIFECYCLE {
                // No runnable exists, so this wake publishes one. The waker
                // keeps its own reference, so the runnable's is counted here.
                IDLE => {
                    // Guarded as in `retain`.
                    if state > isize::MAX as usize {
                        std::process::abort();
                    }
                    (Self::with_lifecycle(state, QUEUED) + REF_ONE, true)
                }
                // A runnable already waits to poll the task, unless it was
                // discarded for teardown to clear the task. Coalesced wakes
                // still exchange, so writes made before them are published to
                // the next acquiring transition.
                QUEUED => (state, false),
                // A poll is running. The wake is recorded so that poll requeues
                // its runnable if it returns pending, and wakes during one poll
                // coalesce into that requeue.
                RUNNING | NOTIFIED => (Self::with_lifecycle(state, NOTIFIED), false),
                // Nothing will poll the task again.
                COMPLETE => return false,
                other => unreachable!("invalid task state {other}"),
            };

            match self
                .0
                .compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return publish,
                Err(actual) => state = actual,
            }
        }
    }

    /// Record a wake that gives up its reference, as `Waker::wake` does. A
    /// published runnable takes the reference over, and otherwise the exchange
    /// releases it.
    ///
    /// The transitions match [`notify_by_ref`](Self::notify_by_ref), except for
    /// whose reference a published runnable holds. Folding the release of an
    /// unused reference into the exchange saves a separate decrement on every
    /// coalesced wake.
    #[inline]
    fn notify_by_value(&self) -> AfterWake {
        let mut state = self.0.load(Ordering::Acquire);
        loop {
            let (next, publish) = match state & LIFECYCLE {
                // No runnable exists, so the waker's reference becomes one, and
                // the count is unchanged.
                IDLE => (Self::with_lifecycle(state, QUEUED), true),
                // A runnable already waits, or nothing will poll again, so the
                // waker's reference is released. The exchange still publishes
                // earlier writes, as in `notify_by_ref`.
                QUEUED | COMPLETE => (state - REF_ONE, false),
                // The wake is recorded for the running poll, as in
                // `notify_by_ref`, and the waker's reference is released.
                RUNNING | NOTIFIED => (Self::with_lifecycle(state, NOTIFIED) - REF_ONE, false),
                other => unreachable!("invalid task state {other}"),
            };

            match self
                .0
                .compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) if publish => return AfterWake::Schedule,
                // Only a completed task can lose its last reference here, since
                // a runnable, a poll, or the reference obliged to clear the
                // task holds one otherwise. The acquiring exchange orders every
                // earlier release before the free.
                Ok(_) if next & REFS == 0 => return AfterWake::Dealloc,
                Ok(_) => return AfterWake::Done,
                Err(actual) => state = actual,
            }
        }
    }

    /// Claim a poll with the runnable, whose reference the poll then holds.
    /// Fails for a stale runnable, whose task was cleared while it waited.
    #[inline]
    fn start_poll(&self) -> bool {
        let mut state = self.0.load(Ordering::Acquire);
        loop {
            // Only a queued task has a runnable to claim. A runnable that finds
            // the task complete is stale.
            if state & LIFECYCLE != QUEUED {
                return false;
            }

            // Acquiring makes the writes of the previous poll and of every
            // wake since then visible to this poll.
            match self.0.compare_exchange_weak(
                state,
                Self::with_lifecycle(state, RUNNING),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => state = actual,
            }
        }
    }

    /// End a poll that returned pending. A true `woken` records a wake by
    /// reference of the task on its polling thread (see [`Polling`]). An
    /// uncancelled task with that flag requeues from `RUNNING` as from
    /// `NOTIFIED`. Going idle releases the runnable's reference in the same
    /// exchange.
    #[inline]
    fn finish_pending(&self, woken: bool) -> AfterPending {
        let mut state = self.0.load(Ordering::Acquire);
        loop {
            // Teardown cleared the task mid-poll and left the future to this
            // poller. The lifecycle stays running until `complete`, so wakes
            // meanwhile publish nothing.
            if state & CANCELLED != 0 {
                return AfterPending::Complete;
            }

            let (next, result) = match state & LIFECYCLE {
                // The poll woke its own task, which the state does not show.
                // The polled runnable becomes the next one, as below.
                RUNNING if woken => (Self::with_lifecycle(state, QUEUED), AfterPending::Requeue),
                // No wake arrived. The next wake publishes a new runnable, so
                // this one is released in the same exchange.
                RUNNING => {
                    // The task set holds a reference to every task that can go
                    // idle, so the runnable's is never the last.
                    assert!(
                        state & REFS > REF_ONE,
                        "idle task would release its last reference"
                    );
                    (
                        Self::with_lifecycle(state, IDLE) - REF_ONE,
                        AfterPending::Done,
                    )
                }
                // A wake arrived and published nothing, so the polled runnable
                // becomes the next one, keeping its reference.
                NOTIFIED => (Self::with_lifecycle(state, QUEUED), AfterPending::Requeue),
                other => unreachable!("task left poll in invalid state {other}"),
            };

            // Releasing publishes the poll's writes to the next poll, or to
            // teardown if the task is cleared while idle.
            match self
                .0
                .compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return result,
                Err(actual) => state = actual,
            }
        }
    }

    /// Mark the task terminal after its final poll, keeping every reference.
    ///
    /// The poller keeps exclusive access to the future afterwards, since no
    /// transition leaves `COMPLETE`, and drops it next.
    #[inline]
    fn complete(&self) {
        let mut state = self.0.load(Ordering::Acquire);
        loop {
            // Only the poller completes a task, and only while its poll runs.
            assert!(
                matches!(state & LIFECYCLE, RUNNING | NOTIFIED),
                "completed task was not running"
            );

            // A pending wake and the `CANCELLED` flag mean nothing once the
            // task is terminal, so only the count survives. Later wakes
            // publish nothing, and `start_poll` and `clear` do nothing.
            match self.0.compare_exchange_weak(
                state,
                (state & REFS) | COMPLETE,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => state = actual,
            }
        }
    }

    /// Mark the task terminal for teardown, keeping every reference. Returns
    /// whether the caller drops the future now. A running task is marked
    /// cancelled instead, and its poller drops the future.
    fn clear(&self) -> bool {
        let mut state = self.0.load(Ordering::Acquire);
        loop {
            let (next, drop_now) = match state & LIFECYCLE {
                // No poll is running, and once the task is terminal none can
                // start, so the caller has exclusive access to the future. A
                // runnable still queued is found stale when taken.
                IDLE | QUEUED => ((state & REFS) | COMPLETE, true),
                // The running poll owns the future. The flag makes the poller
                // complete the task and drop the future when the poll returns,
                // instead of idling or requeueing.
                RUNNING | NOTIFIED => (state | CANCELLED, false),
                // The future is gone, or its poller is dropping it.
                COMPLETE => return false,
                other => unreachable!("invalid task state {other}"),
            };

            // Acquiring makes the last poll's writes visible before the caller
            // drops the future.
            match self
                .0
                .compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return drop_now,
                Err(actual) => state = actual,
            }
        }
    }
}

/// Next step for a worker that polled a runnable.
///
/// [`Runnable::poll`] has already dropped a finished future.
#[must_use = "an ignored result wedges a requeued task or leaves a retired one in its set"]
pub enum AfterPoll {
    /// Nothing. The poll returned pending with no wake during it, so the next
    /// wake publishes a new runnable, or the runnable was stale because its
    /// task was already cleared. Either way the runnable's reference is
    /// released.
    Done,
    /// Queue the carried runnable again. A wake arrived during the pending
    /// poll, so the task needs another poll.
    Requeue(Runnable),
    /// Remove the carried task, which holds the polled runnable's reference,
    /// from its [`Tasks`] set. The future returned ready, panicked, or was
    /// cleared during the poll, and has been dropped.
    Retire(Task),
}

/// Operations that need the concrete future type behind a header, one table
/// per future type.
///
/// Each takes a header pointer that carries the whole allocation's provenance,
/// as described on [`Header`].
struct Vtable {
    /// Poll the future in place. The caller holds the running state.
    poll: unsafe fn(NonNull<Header>, &mut Context<'_>) -> Poll<()>,
    /// Drop the future in place. The caller has exclusive access to it.
    drop_future: unsafe fn(NonNull<Header>),
    /// Free the allocation, whose future is already gone.
    dealloc: unsafe fn(NonNull<Header>),
    /// Byte offset of the cell's [`Links`] from its header.
    trailer: usize,
}

/// Type-erased front of every task allocation.
///
/// Header pointers passed to the vtable, [`Task::from_raw`], [`Header::links`],
/// or the waker functions must derive from the pointer `Task::allocate` leaked,
/// which every `Task` and task waker carries. A pointer made from a `&Header`
/// covers only the header, so reaching the rest of the cell or freeing it
/// through that pointer is undefined behavior, even at the same address.
#[repr(C)]
pub struct Header {
    /// Lifecycle and reference count, changed on any thread by wakers and
    /// references, by the poller, and by teardown.
    state: State,
    /// Operations on the concrete future behind this header.
    vtable: &'static Vtable,
    /// Pool that runs the task, reached by wakes from any thread, without
    /// extending its lifetime.
    pool: Weak<Pool>,
    /// Identity of the [`Tasks`] set that retains the task.
    owner: NonZeroU64,
}

impl Header {
    /// Identity of the [`Tasks`] set that retains the task.
    pub const fn owner(&self) -> NonZeroU64 {
        self.owner
    }

    /// The [`Links`] of the task behind `ptr`.
    ///
    /// # Safety
    ///
    /// `ptr` must point to a live task with the allocation's provenance.
    pub const unsafe fn links(ptr: NonNull<Self>) -> NonNull<Links> {
        // SAFETY: per the contract. The vtable records where this cell type
        // keeps its links, within the same allocation.
        unsafe {
            let offset = ptr.as_ref().vtable.trailer;
            ptr.cast::<u8>().add(offset).cast()
        }
    }
}

/// A task allocation: the erased header, the concrete future, and a trailer.
///
/// `repr(C)` puts the header at offset zero, so the cell and header pointers
/// are one address. The whole cell is aligned with [`CachePadded`], so no two
/// tasks share a line. Depending on the future's layout, its start can share
/// the first line with the header.
#[repr(C)]
struct Cell<F> {
    /// Type-erased state shared by every reference.
    header: Header,
    /// The future, `None` once completed or cleared.
    future: UnsafeCell<Option<F>>,
    /// Links in the task set, after the future, since only insertion,
    /// removal, and teardown touch them.
    links: Links,
    /// Sets the cell's alignment with a zero-sized field.
    _align: [CachePadded<()>; 0],
}

impl<F: Future<Output = ()> + Send + 'static> Cell<F> {
    /// Operations on cells holding this future type. The table is a constant,
    /// so it is promoted to a static that every such cell shares.
    fn vtable() -> &'static Vtable {
        &Vtable {
            poll: Self::poll,
            drop_future: Self::drop_future,
            dealloc: Self::dealloc,
            trailer: mem::offset_of!(Self, links),
        }
    }

    /// Poll the future in place.
    ///
    /// # Safety
    ///
    /// `header` must point to a live `Cell<F>` with the allocation's
    /// provenance, and the caller must hold the running state, which gives it
    /// exclusive access to the future.
    unsafe fn poll(header: NonNull<Header>, cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: the header starts a `Cell<F>` per the contract.
        let cell = unsafe { header.cast::<Self>().as_ref() };
        cell.future.with_mut(|future| {
            // SAFETY: the running state gives this thread exclusive access to
            // the future.
            let future = unsafe { &mut *future };
            let future = future.as_mut().expect("queued task retains its future");

            // SAFETY: the future lives inside the cell and is never moved out
            // of it, so pinning it in place is sound.
            unsafe { Pin::new_unchecked(future) }.poll(cx)
        })
    }

    /// Drop the future in place.
    ///
    /// # Safety
    ///
    /// `header` must point to a live `Cell<F>` with the allocation's
    /// provenance, and the caller must have exclusive access to the future.
    unsafe fn drop_future(header: NonNull<Header>) {
        // SAFETY: per the contract. The old value drops in place, and the
        // slot holds `None` even if its destructor panics.
        unsafe {
            header
                .cast::<Self>()
                .as_ref()
                .future
                .with_mut(|future| *future = None)
        };
    }

    /// Free the cell.
    ///
    /// # Safety
    ///
    /// `header` must point to a `Cell<F>` allocated by [`Task::allocate`], with
    /// the allocation's provenance, that nothing references any more.
    unsafe fn dealloc(header: NonNull<Header>) {
        let cell = header.cast::<Self>();

        // Dropping the future here would run user code wherever the last
        // reference happened to go, possibly under a worker borrow. Checking
        // before taking ownership leaks the cell instead.
        // SAFETY: the last reference is gone, so nothing else touches the
        // future.
        let present = unsafe { cell.as_ref().future.with(|future| (*future).is_some()) };
        assert!(!present, "task freed with its future still present");

        // SAFETY: `Task::allocate` leaked exactly this box, and the last
        // reference is gone.
        drop(unsafe { Box::from_raw(cell.as_ptr()) });
    }
}

/// An owning reference to a task, counted in its state.
///
/// Task set entries are `Task`s, and a [`Runnable`] wraps one. Dropping the
/// last reference frees the cell, whose future must already be gone.
pub struct Task(
    /// Header pointer with the allocation's provenance and one counted reference.
    NonNull<Header>,
);

// SAFETY: `Task::allocate` requires `F: Send`, and the header (including its
// `Weak<Pool>`) is `Send + Sync`. Only the thread that wins the running state,
// clears a nonrunning task, or frees the cell accesses the future, and only the
// holder of the task's shard lock in the task set accesses its links.
unsafe impl Send for Task {}
// SAFETY: the header is `Sync`, and `F: Send` permits `clear` to drop the
// future on another thread. Its state transition grants exclusive access,
// and no `&F` is shared, so `F: Sync` is not needed. The links are guarded as
// described for `Send`.
unsafe impl Sync for Task {}

impl Deref for Task {
    type Target = Header;

    fn deref(&self) -> &Header {
        // SAFETY: an owned reference keeps the cell alive.
        unsafe { self.0.as_ref() }
    }
}

impl Clone for Task {
    fn clone(&self) -> Self {
        self.state.retain();
        Self(self.0)
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        // The count sits in an atomic, so no reference into the rest of the
        // header is live across the decrement while another thread frees the
        // cell.
        if self.state.release() {
            fence(Ordering::Acquire);

            // SAFETY: the last reference is gone, so nothing else reaches the
            // cell, and the vtable frees the allocation `allocate` made.
            unsafe { (self.vtable.dealloc)(self.0) };
        }
    }
}

impl Task {
    /// Allocate a task run by the pool behind `pool`, insert it into `tasks`,
    /// then deliver its first runnable. Outside tests this is the only way to
    /// create a task and deliver its first runnable, so every runnable a worker
    /// receives belongs to a task that the set accepted first. From that
    /// insertion on, teardown of the set can clear the task, also before its
    /// first runnable is delivered or polled. That runnable is then stale and
    /// is discarded where it turns up.
    ///
    /// Returns the new task if the set has closed. The caller clears its
    /// future outside worker borrows.
    pub fn register<F>(future: F, tasks: &Tasks, pool: Weak<Pool>) -> Result<(), Self>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (task, runnable) = Self::allocate(future, tasks, pool);

        // The factory runs after the spawn's open check, so the set checks
        // closure again. Insertion precedes delivery, so a runnable the closed
        // global queue refuses belongs to a task that teardown clears. A
        // refused task goes back to its caller to clear, so its runnable may be
        // discarded.
        if let Err(task) = tasks.insert(task) {
            runnable.discard();
            return Err(task);
        }

        #[cfg(test)]
        tests::after_insert();

        runnable.start();
        Ok(())
    }

    /// Allocate a task for `tasks` to retain, without retaining it or
    /// delivering its first runnable, for tests that place runnables
    /// themselves.
    #[cfg(test)]
    pub fn new<F>(future: F, tasks: &Tasks, pool: Weak<Pool>) -> (Self, Runnable)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        Self::allocate(future, tasks, pool)
    }

    /// Allocate a task for `tasks` to retain, run by the pool behind `pool`,
    /// with its first poll queued. Returns the reference for the set to take
    /// over, and the task's first runnable.
    fn allocate<F>(future: F, tasks: &Tasks, pool: Weak<Pool>) -> (Self, Runnable)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let cell = Box::new(Cell {
            header: Header {
                state: State::new(),
                vtable: Cell::<F>::vtable(),
                pool,
                owner: tasks.id(),
            },
            future: UnsafeCell::new(Some(future)),
            links: Links::default(),
            _align: [],
        });

        // The state counts both references.
        let ptr = NonNull::from(Box::leak(cell)).cast();
        (Self(ptr), Runnable(Self(ptr)))
    }

    /// Whether `waker` is a task's waker, whose data pointer is its task's
    /// header.
    ///
    /// Sleeps use this to match a task waker's identity by its address, without
    /// the lock that guards their stored waker (see [`super::timers`]). A
    /// header outlives every reference to its task. The cell is freed only
    /// after its last reference is released, by a thread that has acquired
    /// every earlier release, and the allocator orders a free before any later
    /// allocation at the same address. So a new task's waker can share a
    /// consumed waker's identity only after everything that preceded the
    /// consumption.
    pub fn is_waker(waker: &Waker) -> bool {
        ptr::eq(waker.vtable(), &WAKER_VTABLE)
    }

    /// The header pointer, with the allocation's provenance, holding no
    /// reference of its own.
    pub const fn as_ptr(&self) -> NonNull<Header> {
        self.0
    }

    /// Give up this reference as a header pointer with the allocation's
    /// provenance.
    pub fn into_raw(self) -> NonNull<Header> {
        ManuallyDrop::new(self).0
    }

    /// Adopt the reference a raw header pointer carries.
    ///
    /// # Safety
    ///
    /// `ptr` must carry a reference the caller gives up, with the allocation's
    /// provenance.
    pub const unsafe fn from_raw(ptr: NonNull<Header>) -> Self {
        Self(ptr)
    }

    /// A waker borrowing this reference for as long as `self` is borrowed.
    fn waker(&self) -> WakerRef<'_> {
        // SAFETY: the vtable expects a header pointer carrying a reference.
        // This one is borrowed from `self`, which outlives the wrapper, and
        // `ManuallyDrop` keeps the waker from releasing it.
        let waker =
            unsafe { Waker::from_raw(RawWaker::new(self.0.as_ptr().cast(), &WAKER_VTABLE)) };

        WakerRef {
            waker: ManuallyDrop::new(waker),
            _task: PhantomData,
        }
    }

    /// Wake with this reference, which a published runnable takes over and the
    /// state exchange releases otherwise.
    fn wake(self) {
        // The exchange decides what happens to this reference, so the
        // destructor must not release it as well.
        let this = ManuallyDrop::new(self);

        match this.state.notify_by_value() {
            AfterWake::Schedule => {
                Runnable(ManuallyDrop::into_inner(this)).schedule();
            }
            AfterWake::Done => {}
            AfterWake::Dealloc => {
                // SAFETY: the exchange released the last reference and acquired
                // every earlier release, so nothing else reaches the cell, and
                // the vtable frees the allocation `allocate` made.
                unsafe { (this.vtable.dealloc)(this.0) };
            }
        }
    }

    /// Wake without giving up this reference.
    fn wake_by_ref(&self) {
        // A poll that wakes its own task on its own thread records the wake
        // there. If it returns pending and teardown has not cleared the task,
        // its end requeues the runnable.
        if Polling::wake(self.0) {
            return;
        }

        if self.state.notify_by_ref() {
            // SAFETY: the exchange counted a reference for the published
            // runnable, which the adopted task takes over, and `self.0`
            // carries the allocation's provenance.
            Runnable(unsafe { Self::from_raw(self.0) }).schedule();
        }
    }

    /// Drop the future in place, or mark a running task for its poller to
    /// drop. Does nothing to a completed task.
    ///
    /// The future's destructor may panic. Callers hold no worker borrow and
    /// choose the panic boundary.
    pub fn clear(&self) {
        // Terminal first, so a late wake cannot publish a runnable.
        if !self.state.clear() {
            return;
        }

        // SAFETY: `self` keeps the cell alive and carries the pointer
        // `allocate` leaked. The state left IDLE or QUEUED for COMPLETE, so no
        // poll is running and none can start.
        unsafe { (self.vtable.drop_future)(self.0) };
    }
}

/// The reference that entitles its holder to poll its task once.
///
/// A runnable comes only from allocation or from a wake that finds the task
/// idle, and a pending poll during which a wake arrived hands its own runnable
/// back. It leaves through its delivery to a worker or the global queue,
/// [`poll`](Self::poll), or [`discard`](Self::discard).
///
/// A lost runnable leaves its task queued with no runnable to poll it, so a
/// later wake publishes nothing. Dropping a runnable any other way therefore
/// panics, unless the thread is already panicking. A runnable may be discarded
/// only when its task is complete, or when another reference is obliged to
/// clear the task: the closed task set's, which teardown drains, or the
/// [`Task`] a refused registration returns to its caller.
#[must_use = "a runnable must be delivered, polled, or discarded"]
pub struct Runnable(
    /// Task reference carrying the exclusive right to start its next poll.
    Task,
);

impl Runnable {
    /// Deliver the runnable for `origin`, a new task's first or a woken task's.
    /// When the current worker belongs to the task's pool and is not closing,
    /// [`Pool::place`] places the runnable in its run queue or hands it back,
    /// with the poll's first spawn when a second spawn takes it back, as its
    /// documentation describes. Otherwise, or when handed back, it goes to the
    /// pool's global queue after the borrow, and the push wakes a parked
    /// worker, or up to two for a pair. The caller must hold no `Local` borrow,
    /// since delivery can borrow the current worker.
    #[inline]
    fn deliver(self, origin: Origin) {
        // Polls and destructors run without the local borrow, so a wake from
        // inside one can take it here. A closing worker polls nothing more, so
        // its wakes go to the global queue. Another worker runs them from
        // there, and once the queue has closed they are discarded.
        let owner = self.0.owner;
        let (placed, from) =
            Local::with_current(
                |local| match local.and_then(|local| local.seat_for(owner)) {
                    Some((ready, pool, index)) => {
                        (pool.place(ready, index, origin, self), Some(index))
                    }
                    None => (Placed::Global(self), None),
                },
            );

        // Outside the borrow.
        match placed {
            Placed::Local => {}
            Placed::Global(runnable) => runnable.push_global(from),
            Placed::GlobalPair(first, second) => {
                if let Some(pool) = second.0.pool.upgrade() {
                    pool.inject_pair(first, second, from);
                } else {
                    first.discard();
                    second.discard();
                }
            }
        }
    }

    /// Deliver a woken task's runnable. Both wakers call this one function.
    fn schedule(self) {
        self.deliver(Origin::Wake);
    }

    /// Deliver a new task's first runnable. Registration calls this one
    /// function.
    fn start(self) {
        self.deliver(Origin::Spawn);
    }

    /// Deliver a new task's first runnable, as registration does.
    #[cfg(test)]
    pub fn spawn(self) {
        self.start();
    }

    /// Push the runnable into its pool's global queue, from pool worker
    /// `from` or, for `None`, a thread outside the pool.
    ///
    /// A closed queue, or a pool that is gone, discards it. The pool closes
    /// its queue only after the task set, so teardown clears the task or
    /// already has.
    fn push_global(self, from: Option<u32>) {
        let Some(pool) = self.0.pool.upgrade() else {
            self.discard();
            return;
        };
        pool.inject(self, from);
    }

    /// Poll the task, containing panics.
    ///
    /// `owner` is the identity of the polling pool's task set. A runnable of
    /// another pool panics before its future runs on the wrong worker.
    ///
    /// The caller holds no worker borrow, since the poll and the destructors it
    /// runs are user code.
    pub fn poll(self, owner: NonZeroU64) -> AfterPoll {
        assert_eq!(
            self.0.owner, owner,
            "runnable must be polled by its own runtime"
        );

        // A runnable whose task was already cleared is stale.
        if !self.0.state.start_poll() {
            self.discard();
            return AfterPoll::Done;
        }

        // The poll and the destructors it may run stay behind one boundary,
        // and a panic completes the task like a ready future does. The waker
        // borrows this runnable's reference, so passing it counts nothing.
        let task = &self.0;

        // From here until the contained poll returns or unwinds, a wake by
        // reference of this task on this thread is recorded here, also one from
        // a destructor that runs inside that poll or from the destruction of a
        // caught panic's payload, unless a nested poll holds the record at that
        // moment. The record ends before the task is completed and its future
        // dropped below, so a wake from that drop goes through the state.
        let polling = Polling::enter(task.0);
        let polled = Panics::contain(|| {
            let waker = task.waker();
            let mut cx = Context::from_waker(&waker);

            // SAFETY: the runnable's reference keeps the cell alive, and its
            // pointer is the one `allocate` leaked. `start_poll` granted this
            // thread exclusive access to the future until the state leaves
            // RUNNING or NOTIFIED below.
            unsafe { (task.vtable.poll)(task.0, &mut cx) }
        });
        let woken = polling.leave();

        // A pending poll leaves the task idle or requeues this runnable, unless
        // teardown cleared the task meanwhile, which completes it below.
        if matches!(polled, Some(Poll::Pending)) {
            match task.state.finish_pending(woken) {
                AfterPending::Done => {
                    // The exchange released this runnable's reference.
                    mem::forget(self);
                    return AfterPoll::Done;
                }
                AfterPending::Requeue => return AfterPoll::Requeue(self),
                AfterPending::Complete => {}
            }
        }

        // Publish the terminal state before destructors run. A destructor may
        // wake this task or panic, and either must observe a completed cell.
        task.state.complete();

        // SAFETY: the cell is alive as for the poll, and exclusive access
        // continues past `complete`, since `start_poll` and `clear` both do
        // nothing once the state is COMPLETE.
        Panics::contain(|| unsafe { (task.vtable.drop_future)(task.0) });
        AfterPoll::Retire(self.into_task())
    }

    /// Release the runnable where the contract on [`Runnable`] permits it.
    pub fn discard(self) {
        drop(self.into_task());
    }

    /// The runnable's reference as a plain task, without the drop check.
    fn into_task(self) -> Task {
        Task(ManuallyDrop::new(self).0.as_ptr())
    }
}

impl Drop for Runnable {
    fn drop(&mut self) {
        // A second panic while unwinding would abort, and the task field still
        // releases its reference after this returns or panics.
        if thread::panicking() {
            return;
        }
        panic!("runnable dropped without being scheduled, polled, or discarded");
    }
}

/// A waker that borrows a task's reference instead of counting its own, so it
/// lives no longer than the borrow of that task. Cloning it counts a reference
/// as usual.
struct WakerRef<'a> {
    /// Never dropped, since it holds no reference of its own.
    waker: ManuallyDrop<Waker>,
    /// Ties the waker to the borrowed task.
    _task: PhantomData<&'a Task>,
}

impl Deref for WakerRef<'_> {
    type Target = Waker;

    fn deref(&self) -> &Waker {
        &self.waker
    }
}

/// Waker operations on a header pointer that carries one reference.
static WAKER_VTABLE: RawWakerVTable =
    RawWakerVTable::new(waker_clone, waker_wake, waker_wake_by_ref, waker_drop);

/// Borrow the header behind a waker's data pointer.
///
/// # Safety
///
/// `ptr` must be a header pointer carrying a reference that outlives `'a`.
const unsafe fn header<'a>(ptr: *const ()) -> &'a Header {
    // SAFETY: per the contract, the reference keeps the cell alive.
    unsafe { &*ptr.cast::<Header>() }
}

/// Take over the reference behind a waker's data pointer.
///
/// # Safety
///
/// `ptr` must be a header pointer with the allocation's provenance, carrying a
/// reference the caller gives up. A caller that keeps the reference must never
/// drop the result, and must use it only while that reference lives.
const unsafe fn task(ptr: *const ()) -> Task {
    // SAFETY: per the contract.
    unsafe { Task::from_raw(NonNull::new_unchecked(ptr.cast_mut().cast())) }
}

/// Clone a waker, counting one more reference.
///
/// # Safety
///
/// `ptr` must be the data pointer of a waker built on [`WAKER_VTABLE`].
unsafe fn waker_clone(ptr: *const ()) -> RawWaker {
    // SAFETY: waker vtables receive the pointer their waker was built from.
    unsafe { header(ptr) }.state.retain();
    RawWaker::new(ptr, &WAKER_VTABLE)
}

/// Wake with the waker's reference, which a published runnable takes over.
///
/// # Safety
///
/// `ptr` must be the data pointer of a waker built on [`WAKER_VTABLE`].
unsafe fn waker_wake(ptr: *const ()) {
    // SAFETY: waker vtables receive the pointer their waker was built from,
    // and `wake` consumes the waker's reference.
    unsafe { task(ptr) }.wake();
}

/// Wake without releasing the waker's reference.
///
/// # Safety
///
/// `ptr` must be the data pointer of a waker built on [`WAKER_VTABLE`].
unsafe fn waker_wake_by_ref(ptr: *const ()) {
    // SAFETY: waker vtables receive the pointer their waker was built from.
    // The waker keeps its reference, which `ManuallyDrop` never releases.
    ManuallyDrop::new(unsafe { task(ptr) }).wake_by_ref();
}

/// Release the waker's reference.
///
/// # Safety
///
/// `ptr` must be the data pointer of a waker built on [`WAKER_VTABLE`].
unsafe fn waker_drop(ptr: *const ()) {
    // SAFETY: waker vtables receive the pointer their waker was built from,
    // and dropping the waker releases its reference.
    drop(unsafe { task(ptr) });
}

/// Task lifecycle, reference, layout, and destruction contracts, also run by Miri.
#[cfg(test)]
#[commonware_macros::test_group("miri")]
pub mod tests {
    use super::*;
    use crate::{
        iouring::sched::{
            queue::Push,
            queues::{LocalQueue, Ready},
        },
        utils::extract_panic_message,
    };
    use commonware_utils::sync::Mutex;
    use std::{
        cell::RefCell,
        future::{pending, poll_fn},
        marker::PhantomPinned,
        panic::{AssertUnwindSafe, catch_unwind},
        ptr,
        sync::{
            Arc, Barrier,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    thread_local! {
        /// Callback run once by this thread's next registration, after the set
        /// retains the task and before its first runnable is delivered.
        pub static AFTER_INSERT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Run the callback a test installed for the window between retention and
    /// delivery of the first runnable.
    pub fn after_insert() {
        // A spawn from a TLS destructor can run after this key is destroyed.
        if let Some(callback) = AFTER_INSERT.try_with(RefCell::take).ok().flatten() {
            callback();
        }
    }

    /// Record when a task's captured state is destroyed.
    struct DropCount(Arc<AtomicUsize>);

    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Future whose destructor records its invocation and panics.
    struct PanicsOnDrop {
        /// Whether its first poll completes or leaves disposal to teardown.
        complete: bool,
        /// Number of times the destructor was invoked.
        drops: Arc<AtomicUsize>,
    }

    impl Future for PanicsOnDrop {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
            if self.complete {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    impl Drop for PanicsOnDrop {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
            panic!("future drop panic");
        }
    }

    /// Future that keeps its own waker and wakes it when dropped. It finishes
    /// on its first poll when `complete` is set.
    struct WakesOnDrop {
        /// Task waker retained for the destructor's wake.
        waker: Option<Waker>,
        /// Whether its first poll completes.
        complete: bool,
        /// Count destruction of the future's captured state.
        _drops: DropCount,
    }

    impl Future for WakesOnDrop {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            self.waker = Some(cx.waker().clone());
            if self.complete {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    impl Drop for WakesOnDrop {
        fn drop(&mut self) {
            if let Some(waker) = self.waker.take() {
                waker.wake();
            }
        }
    }

    /// How a poll wakes its own task.
    #[derive(Clone, Copy, Debug)]
    enum Wake {
        /// By reference on the polling thread, which that thread records.
        Recorded,
        /// By value, through a clone of the poll's waker, which the state
        /// records through `State::notify_by_value`.
        Owned,
        /// By reference on another thread, which the state records through
        /// `State::notify_by_ref`.
        Foreign,
    }

    impl Wake {
        /// Every way, the two that reach the state last.
        const ALL: [Self; 3] = [Self::Recorded, Self::Owned, Self::Foreign];

        /// Wake the task that `cx` polls, and return once the wake has landed.
        fn wake(self, cx: &Context<'_>) {
            match self {
                Self::Recorded => cx.waker().wake_by_ref(),
                Self::Owned => {
                    let waker = cx.waker().clone();
                    waker.wake();
                }
                Self::Foreign => {
                    let waker = cx.waker();
                    thread::scope(|scope| {
                        scope.spawn(|| waker.wake_by_ref());
                    });
                }
            }
        }
    }

    /// Future that wakes itself `wakes` times per poll, each time as `wake`
    /// says, and finishes after `polls`.
    struct SelfWaker {
        /// How each notification reaches the task.
        wake: Wake,
        /// Notifications issued during each poll.
        wakes: usize,
        /// Polls remaining before completion.
        polls: usize,
        /// Count destruction of the future's captured state.
        _drops: DropCount,
    }

    impl Future for SelfWaker {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            for _ in 0..self.wakes {
                self.wake.wake(cx);
            }
            self.polls -= 1;
            if self.polls == 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    /// Future aligned beyond the cell's own alignment, above every padding unit
    /// crossbeam uses (at most 256 bytes), that must not move once pinned. It
    /// records its address on every poll and when dropped, since a failed
    /// assertion inside either would be contained by the poll.
    #[repr(align(512))]
    struct OverAligned {
        /// Polls left until ready.
        remaining: AtomicUsize,
        /// Addresses seen by each poll, then by the destructor.
        addresses: Arc<Mutex<Vec<usize>>>,
        /// Prevent moving the future after pinning.
        _pinned: PhantomPinned,
    }

    impl Future for OverAligned {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
            self.addresses.lock().push(ptr::from_ref(&*self).addr());
            if self.remaining.fetch_sub(1, Ordering::Relaxed) == 1 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    impl Drop for OverAligned {
        fn drop(&mut self) {
            self.addresses.lock().push(ptr::from_ref(self).addr());
        }
    }

    /// A pool of one worker that never runs, so every wake takes the global
    /// queue path.
    pub fn pool() -> Arc<Pool> {
        Arc::new(Pool::new(1).0)
    }

    impl Ready {
        /// A run queue over a fresh queue that no pool reads.
        pub fn private() -> Self {
            LocalQueue::shared().owner()
        }
    }

    /// Queue `runnable` in `ready`. Panics if `ready` has no room for it.
    pub fn queue(ready: &mut Ready, runnable: Runnable) {
        match ready.push(runnable) {
            Push::Pushed(_) => {}
            Push::Overflow(..) | Push::Claimed(_) => panic!("the run queue must have room"),
        }
    }

    /// Retain a task of `pool` in `set` and queue its first runnable in
    /// `ready`, returning the caller's own reference.
    fn insert(
        set: &Tasks,
        ready: &mut Ready,
        pool: &Arc<Pool>,
        future: impl Future<Output = ()> + Send + 'static,
    ) -> Task {
        let (task, runnable) = Task::new(future, set, Arc::downgrade(pool));
        assert!(set.insert(task.clone()).is_ok());
        queue(ready, runnable);
        task
    }

    /// Remove a completed task from `set`, which must still retain it.
    fn retire(set: &Tasks, task: Task) {
        assert!(set.remove(&task).is_some(), "completed task not retained");
    }

    /// References held to `task`, including the caller's.
    pub fn refs(task: &Task) -> usize {
        (task.state.0.load(Ordering::Acquire) & REFS) / REF_ONE
    }

    /// The task `runnable` entitles its holder to poll.
    pub const fn task_of(runnable: &Runnable) -> &Task {
        &runnable.0
    }

    /// Whether teardown cleared `task` during a poll and left its future to
    /// the poller.
    pub fn cancelled(task: &Task) -> bool {
        task.state.0.load(Ordering::Acquire) & CANCELLED != 0
    }

    /// Take the runnables pushed into `pool`'s global queue.
    fn scheduled(pool: &Pool) -> Vec<Runnable> {
        std::iter::from_fn(|| pool.pop()).collect()
    }

    /// The whole cell is aligned with `CachePadded`, and the header, which fits
    /// one 64-byte line, shares the first line with the future. Where the unit
    /// holds that line (128 bytes on x86_64 and aarch64), a small future, its
    /// header, and the trailer take exactly one unit.
    #[test]
    fn test_cell_is_aligned_as_a_whole() {
        /// Task cell carrying a minimal pending future.
        type Small = Cell<std::future::Pending<()>>;
        assert!(std::mem::size_of::<Header>() <= 64);
        let unit = std::mem::align_of::<CachePadded<()>>();
        assert_eq!(std::mem::align_of::<Small>(), unit);
        if unit >= 64 {
            assert_eq!(std::mem::size_of::<Small>(), unit);
        }
    }

    /// The vtable's trailer offset reaches the cell's own links, for futures
    /// smaller than, larger than, and aligned beyond the header.
    #[test]
    fn test_links_follow_the_future() {
        /// Check that this future's trailer offset reaches its own links.
        fn check<F: Future<Output = ()> + Send + 'static>(future: F) {
            let set = Tasks::new(1);
            let (task, runnable) = Task::new(future, &set, Weak::new());
            let cell = task.as_ptr().cast::<Cell<F>>();
            // SAFETY: the task's reference keeps the cell alive, and `allocate`
            // leaked a `Cell<F>` at this pointer.
            let expected = unsafe { ptr::addr_of!((*cell.as_ptr()).links) };
            // SAFETY: the task's reference keeps the cell alive.
            let links = unsafe { Header::links(task.as_ptr()) };
            assert_eq!(links.as_ptr().cast_const(), expected);
            task.clear();
            runnable.discard();
        }

        check(pending::<()>());

        // The array is used after the suspension point, so the future keeps it.
        let large = async {
            let large = [0_u8; 300];
            pending::<()>().await;
            std::hint::black_box(&large);
        };
        assert!(std::mem::size_of_val(&large) >= 300);
        check(large);
        check(OverAligned {
            remaining: AtomicUsize::new(usize::MAX),
            addresses: Arc::new(Mutex::new(Vec::new())),
            _pinned: PhantomPinned,
        });
    }

    /// The shared header, including its pool handle, can cross threads.
    #[test]
    fn test_header_is_send_sync() {
        /// Require the type to move and share safely between threads.
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<Header>();
    }

    /// A runnable polled by a pool whose task set does not retain its task
    /// panics before the future runs.
    #[test]
    fn test_runnable_of_another_runtime_is_not_polled() {
        let set = Tasks::new(1);
        let other = Tasks::new(1);
        let polled = Arc::new(AtomicUsize::new(0));
        let future = {
            let polled = polled.clone();
            poll_fn(move |_| {
                polled.fetch_add(1, Ordering::Relaxed);
                Poll::<()>::Pending
            })
        };
        let (task, runnable) = Task::new(future, &set, Weak::new());
        let panic = catch_unwind(AssertUnwindSafe(|| drop(runnable.poll(other.id())))).unwrap_err();
        assert!(
            extract_panic_message(&*panic).contains("runnable must be polled by its own runtime")
        );
        assert_eq!(polled.load(Ordering::Relaxed), 0);
        assert_eq!(refs(&task), 1);
        task.clear();
    }

    /// Dropping a runnable without scheduling, polling, or discarding it panics
    /// and still releases its reference. A runnable dropped while the thread
    /// unwinds releases its reference without a second panic.
    #[test]
    fn test_dropped_runnable_panics_unless_unwinding() {
        let set = Tasks::new(1);
        let (task, runnable) = Task::new(pending::<()>(), &set, Weak::new());
        let panic = catch_unwind(AssertUnwindSafe(|| drop(runnable))).unwrap_err();
        assert_eq!(
            extract_panic_message(&*panic),
            "runnable dropped without being scheduled, polled, or discarded"
        );
        assert_eq!(refs(&task), 1);

        let (other, runnable) = Task::new(pending::<()>(), &set, Weak::new());
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _runnable = runnable;
            panic!("original panic");
        }))
        .unwrap_err();
        assert_eq!(extract_panic_message(&*panic), "original panic");
        assert_eq!(refs(&other), 1);

        task.clear();
        other.clear();
    }

    /// Every waker and runnable counts a reference, and the last one frees the
    /// cell.
    #[test]
    fn test_wakers_hold_references_until_the_cell_is_freed() {
        let pool = pool();
        let set = Tasks::new(1);

        // A new task holds the caller's reference, its first runnable's, and
        // one weak pool reference.
        let (task, runnable) = Task::new(pending::<()>(), &set, Arc::downgrade(&pool));
        assert_eq!(refs(&task), 2);
        assert_eq!(Arc::weak_count(&pool), 1);

        // Polling borrows the runnable's reference for the waker it passes in,
        // and going idle releases it.
        assert!(matches!(runnable.poll(set.id()), AfterPoll::Done));
        assert_eq!(refs(&task), 1);

        // Cloned wakers count, and dropped ones release.
        let waker = Waker::clone(&task.waker());
        let other = waker.clone();
        assert_eq!(refs(&task), 3);
        drop(other);
        assert_eq!(refs(&task), 2);

        // Waking by value hands the waker's reference to the published
        // runnable.
        waker.wake();
        assert_eq!(refs(&task), 2);
        let mut runnables = scheduled(&pool);
        assert_eq!(runnables.len(), 1);
        let runnable = runnables.pop().unwrap();
        assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
        runnable.discard();
        assert_eq!(refs(&task), 1);

        // The last reference frees the cell, and with it the pool reference.
        task.clear();
        drop(task);
        assert_eq!(Arc::weak_count(&pool), 0);
    }

    /// Duplicate wakes from a foreign thread push one runnable into the global
    /// queue.
    #[test]
    fn test_foreign_wakes_coalesce_into_one_runnable() {
        let pool = pool();
        let set = Tasks::new(1);
        let mut ready = Ready::private();
        let task = insert(&set, &mut ready, &pool, pending());
        assert!(matches!(
            ready.pop().unwrap().poll(set.id()),
            AfterPoll::Done
        ));

        // Wakes from a thread without a worker go to the global queue, and
        // duplicates publish one runnable. The coalesced wake by value releases
        // its reference, leaving the set's, the caller's, and the runnable's.
        let waker = Waker::clone(&task.waker());
        thread::spawn(move || {
            waker.wake_by_ref();
            waker.wake_by_ref();
            waker.wake();
        })
        .join()
        .unwrap();
        assert_eq!(refs(&task), 3);
        let mut runnables = scheduled(&pool);
        assert_eq!(runnables.len(), 1);

        // The runnable polls the task again, which leaves it idle once more.
        queue(&mut ready, runnables.pop().unwrap());
        assert!(matches!(
            ready.pop().unwrap().poll(set.id()),
            AfterPoll::Done
        ));
        assert!(scheduled(&pool).is_empty());
        task.clear();
        drop(set.teardown());
    }

    /// A running poll keeps exclusive access before and after a wake.
    #[test]
    fn test_running_poll_cannot_be_claimed_again() {
        let state = State::new();
        assert!(state.start_poll());

        // A running poll cannot be claimed again.
        assert!(!state.start_poll());

        // A wake during the poll records a requeue without publishing a
        // runnable.
        assert!(!state.notify_by_ref());
        assert!(!state.start_poll());
    }

    /// Wakes during a pending poll requeue the polled runnable once, wherever
    /// they are recorded: on the polling thread, or in the state, where the
    /// first moves the task to `NOTIFIED` and the others coalesce with it. A
    /// poll that completes drops the wakes it received.
    #[test]
    fn test_wakes_during_poll_coalesce_into_one_requeue() {
        for wake in Wake::ALL {
            let drops = Arc::new(AtomicUsize::new(0));
            let pool = pool();
            let set = Tasks::new(1);
            let mut ready = Ready::private();
            let task = insert(
                &set,
                &mut ready,
                &pool,
                SelfWaker {
                    wake,
                    wakes: 3,
                    polls: 2,
                    _drops: DropCount(drops.clone()),
                },
            );

            // A pending poll with recorded wakes hands its runnable back rather
            // than publishing another one, and the wakes cost no reference.
            let AfterPoll::Requeue(runnable) = ready.pop().unwrap().poll(set.id()) else {
                panic!("self-woken pending poll must requeue ({wake:?})");
            };
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            assert!(scheduled(&pool).is_empty());
            assert_eq!(refs(&task), 3);

            // The final poll is woken as well. It completes the task, from
            // `NOTIFIED` where the state recorded the wakes, so they requeue
            // nothing.
            let AfterPoll::Retire(retired) = runnable.poll(set.id()) else {
                panic!("final poll must complete ({wake:?})");
            };
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            retire(&set, retired);
            assert!(scheduled(&pool).is_empty());
            assert_eq!(refs(&task), 1);
        }
    }

    /// A poll that wakes its own task by reference records the wake on its
    /// thread and leaves the state alone, and a wake of the same task from
    /// another thread during that poll goes through the state. Either requeues
    /// the polled runnable, once. A wake of another task during the poll
    /// publishes that task's runnable as usual, and a poll of another task
    /// nested in the poll records that task's own wake and gives the outer poll
    /// its record back.
    #[test]
    fn test_self_wake_during_poll_is_recorded_on_the_polling_thread() {
        for foreign in [false, true] {
            let pool = pool();
            let set = Tasks::new(1);
            let mut ready = Ready::private();
            let owner = set.id();

            // A task that wakes itself once, for the poll to poll inside
            // itself.
            let drops = Arc::new(AtomicUsize::new(0));
            let nested = insert(
                &set,
                &mut ready,
                &pool,
                SelfWaker {
                    wake: Wake::Recorded,
                    wakes: 1,
                    polls: 2,
                    _drops: DropCount(drops.clone()),
                },
            );
            let inner = Arc::new(Mutex::new(ready.pop()));

            // An idle task for the poll to wake.
            let other = insert(&set, &mut ready, &pool, pending::<()>());
            assert!(matches!(
                ready.pop().unwrap().poll(set.id()),
                AfterPoll::Done
            ));

            // The lifecycle the polled task shows after its own wake and at the
            // end of its poll.
            let own: Arc<Mutex<Option<Task>>> = Arc::new(Mutex::new(None));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let task = insert(&set, &mut ready, &pool, {
                let (own, seen, other) = (own.clone(), seen.clone(), other.clone());
                let inner = inner.clone();
                let mut polls = 0;
                poll_fn(move |cx| {
                    let lifecycle = || {
                        let own = own.lock();
                        own.as_ref().unwrap().state.0.load(Ordering::Acquire) & LIFECYCLE
                    };
                    polls += 1;
                    if polls == 2 {
                        return Poll::Ready(());
                    }

                    cx.waker().wake_by_ref();
                    seen.lock().push(lifecycle());

                    // The nested poll's own wake requeues its runnable and
                    // leaves this poll's record, flag included, as it was.
                    let runnable = inner.lock().take().unwrap();
                    let AfterPoll::Requeue(runnable) = runnable.poll(owner) else {
                        panic!("nested self-woken pending poll must requeue");
                    };
                    *inner.lock() = Some(runnable);
                    if foreign {
                        let waker = cx.waker();
                        thread::scope(|scope| {
                            scope.spawn(|| waker.wake_by_ref());
                        });
                    }
                    other.waker().wake_by_ref();
                    seen.lock().push(lifecycle());
                    Poll::Pending
                })
            });
            *own.lock() = Some(task.clone());

            // The pending poll hands its runnable back, although a poll nested
            // in it came after its own wake, and only the other task's wake
            // published a runnable.
            let AfterPoll::Requeue(runnable) = ready.pop().unwrap().poll(set.id()) else {
                panic!("self-woken pending poll must requeue");
            };
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            assert_eq!(
                *seen.lock(),
                [RUNNING, if foreign { NOTIFIED } else { RUNNING }]
            );
            let published = scheduled(&pool);
            assert_eq!(published.len(), 1);
            assert_eq!(task_of(&published[0]).as_ptr(), other.as_ptr());
            for runnable in published {
                runnable.discard();
            }

            // The requeued runnable polls the task to completion.
            let AfterPoll::Retire(retired) = runnable.poll(set.id()) else {
                panic!("final poll must complete");
            };
            retire(&set, retired);
            own.lock().take();
            assert_eq!(refs(&task), 1);
            other.clear();
            retire(&set, other);

            // The nested task's requeued runnable completes it.
            let runnable = inner.lock().take().unwrap();
            let AfterPoll::Retire(retired) = runnable.poll(set.id()) else {
                panic!("nested final poll must complete");
            };
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            retire(&set, retired);
            assert_eq!(refs(&nested), 1);
        }
    }

    /// A poll's record gives way to the record of a poll nested in it and comes
    /// back with its own flag when the nested poll ends, whether that poll
    /// returns or unwinds, as a poll can in a loom build. No record is left
    /// once the outer poll ends.
    #[test]
    fn test_polling_record_is_restored_after_a_nested_poll_returns_or_unwinds() {
        let pool = pool();
        let set = Tasks::new(1);
        let mut ready = Ready::private();

        // Two idle tasks, whose headers the records name.
        let mut idle = || {
            let task = insert(&set, &mut ready, &pool, pending::<()>());
            assert!(matches!(
                ready.pop().unwrap().poll(set.id()),
                AfterPoll::Done
            ));
            task
        };
        let (outer, inner) = (idle(), idle());

        for unwind in [false, true] {
            for outer_woken in [false, true] {
                let record = Polling::enter(outer.0);
                if outer_woken {
                    assert!(Polling::wake(outer.0));
                }

                // The nested poll's record names its own task only, and the
                // poll wakes that task before it returns or unwinds.
                let nested = catch_unwind(AssertUnwindSafe(|| {
                    let record = Polling::enter(inner.0);
                    assert!(!Polling::wake(outer.0));
                    assert!(Polling::wake(inner.0));
                    assert!(!unwind, "nested poll unwinds");
                    record.leave()
                }));
                assert_eq!(nested.ok(), (!unwind).then_some(true));

                // The outer record is back, naming the outer task, with the
                // flag it had, not the nested poll's.
                POLLING.with(|polling| {
                    assert!(std::ptr::eq(polling.task.get(), outer.0.as_ptr()));
                });
                assert!(!Polling::wake(inner.0));
                assert_eq!(record.leave(), outer_woken);

                // No record is left.
                assert!(!Polling::wake(outer.0));
                assert!(!Polling::wake(inner.0));
            }
        }

        for task in [outer, inner] {
            task.clear();
            retire(&set, task);
        }
    }

    /// A panicking poll completes its task, which leaves the set, and its
    /// waker reaches neither the set nor a later task.
    #[test]
    fn test_poll_panic_completes_the_task_and_leaves_the_set() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pool = pool();
        let set = Tasks::new(1);
        let mut ready = Ready::private();
        let guard = DropCount(drops.clone());
        let first = insert(&set, &mut ready, &pool, async move {
            let _guard = guard;
            panic!("poll panic");
        });
        let waker = Waker::clone(&first.waker());

        // The panicking poll completes the task and drops its future.
        let AfterPoll::Retire(retired) = ready.pop().unwrap().poll(set.id()) else {
            panic!("panicking poll must complete the task");
        };
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        retire(&set, retired);
        assert_eq!(set.live(), 0);

        // The completed task's waker neither publishes nor reaches the next
        // task.
        let second = insert(&set, &mut ready, &pool, pending());
        assert!(matches!(
            ready.pop().unwrap().poll(set.id()),
            AfterPoll::Done
        ));
        waker.wake_by_ref();
        assert!(scheduled(&pool).is_empty());
        drop(waker);
        assert_eq!(refs(&first), 1);
        assert_eq!(set.live(), 1);
        second.clear();
        drop(set.teardown());
    }

    /// A task registered from a thread without a worker joins the set at once
    /// and pushes its first runnable into the global queue. A closed queue or
    /// a dropped pool discards the runnable and leaves the task to teardown,
    /// and a closed set returns the new task to the caller with its future
    /// intact and its runnable discarded.
    #[test]
    fn test_foreign_registration_retains_the_task_and_queues_its_runnable_globally() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pool = pool();
        let set = Tasks::new(1);

        // The set retains the task, and its first runnable goes to the global
        // queue.
        assert!(Task::register(pending(), &set, Arc::downgrade(&pool)).is_ok());
        assert_eq!(set.live(), 1);
        let mut runnables = scheduled(&pool);
        assert_eq!(runnables.len(), 1);
        let runnable = runnables.pop().unwrap();
        assert_eq!(refs(task_of(&runnable)), 2);
        runnable.discard();

        // A closed queue or a dropped pool discards the runnable, and the set
        // keeps the task until teardown clears it.
        pool.close();
        assert!(Task::register(pending(), &set, Arc::downgrade(&pool)).is_ok());
        let gone = Arc::downgrade(&pool);
        drop(pool);
        assert!(Task::register(pending(), &set, gone).is_ok());
        assert_eq!(set.live(), 3);

        // Closing hands out each task with the set's reference as its only
        // one, and a closed set rejects a new task without dropping its future.
        let retained = set.teardown();
        assert_eq!(retained.len(), 3);
        assert!(retained.iter().all(|task| refs(task) == 1));
        let guard = DropCount(drops.clone());
        let registered = Task::register(
            async move {
                let _guard = guard;
                pending::<()>().await;
            },
            &set,
            Weak::new(),
        );
        let Err(rejected) = registered else {
            panic!("a closed set must reject the task");
        };
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert_eq!(refs(&rejected), 1);
        rejected.clear();
        assert_eq!(drops.load(Ordering::Relaxed), 1);

        for task in retained {
            task.clear();
        }
    }

    /// A wake whose pool's global queue is closed, or whose pool is gone,
    /// discards its runnable and releases its reference.
    #[test]
    fn test_wake_to_a_closed_or_dropped_pool_discards_its_runnable() {
        let set = Tasks::new(1);
        let mut ready = Ready::private();
        let closed = pool();
        let dropped = pool();
        let first = insert(&set, &mut ready, &closed, pending());
        let second = insert(&set, &mut ready, &dropped, pending());
        for _ in 0..2 {
            assert!(matches!(
                ready.pop().unwrap().poll(set.id()),
                AfterPoll::Done
            ));
        }

        // Each wake publishes a runnable no worker will take, and discards it,
        // leaving the set's reference and the caller's.
        closed.close();
        first.wake_by_ref();
        assert_eq!(refs(&first), 2);
        drop(dropped);
        second.wake_by_ref();
        assert_eq!(refs(&second), 2);

        // Both tasks stay queued without a runnable until teardown clears them.
        for task in set.teardown() {
            task.clear();
        }
    }

    /// A future whose destructor wakes its own task finds it terminal, whether
    /// teardown clears it or its final poll completes it.
    #[test]
    fn test_destructor_waking_its_own_task_publishes_nothing() {
        for complete in [false, true] {
            let drops = Arc::new(AtomicUsize::new(0));
            let pool = pool();
            let set = Tasks::new(1);
            let mut ready = Ready::private();
            let task = insert(
                &set,
                &mut ready,
                &pool,
                WakesOnDrop {
                    waker: None,
                    complete,
                    _drops: DropCount(drops.clone()),
                },
            );

            match ready.pop().unwrap().poll(set.id()) {
                AfterPoll::Retire(retired) => retire(&set, retired),
                AfterPoll::Done => task.clear(),
                _ => panic!("the poll must complete or leave the task idle"),
            }
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert!(scheduled(&pool).is_empty());
            assert_eq!(refs(&task), if complete { 1 } else { 2 });
            drop(set.teardown());
        }
    }

    /// Teardown detaches idle and queued tasks, drops each future once, and
    /// leaves nothing to poll.
    #[test]
    fn test_clear_detaches_tasks_in_each_state() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pool = pool();
        let set = Tasks::new(1);
        let mut ready = Ready::private();
        let handles = [(); 3].map(|_| {
            let guard = DropCount(drops.clone());
            insert(&set, &mut ready, &pool, async move {
                let _guard = guard;
                pending::<()>().await;
            })
        });

        // Leave one task idle, one queued with its runnable held outside the
        // worker, and one queued with its runnable still in the run queue.
        assert!(matches!(
            ready.pop().unwrap().poll(set.id()),
            AfterPoll::Done
        ));
        assert!(matches!(
            ready.pop().unwrap().poll(set.id()),
            AfterPoll::Done
        ));
        handles[1].wake_by_ref();
        let mut runnables = scheduled(&pool);
        assert_eq!(runnables.len(), 1);

        // The run queue's runnable is discarded, and closing and draining
        // the set hands out every task. Neither drops a future.
        ready.discard();
        assert!(ready.is_empty());
        let retired = set.teardown();
        assert_eq!(retired.len(), 3);
        assert!(set.drain(0).next().is_none());
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        // Clearing each detached task drops its future once, even when repeated.
        for task in &retired {
            task.clear();
            task.clear();
        }
        assert_eq!(drops.load(Ordering::Relaxed), 3);

        // Wakes after clearing publish nothing, and polling a leftover runnable
        // only releases it, leaving the handle's and the one handed out.
        for task in &handles {
            task.wake_by_ref();
        }
        assert!(scheduled(&pool).is_empty());
        assert!(matches!(
            runnables.pop().unwrap().poll(set.id()),
            AfterPoll::Done
        ));
        assert_eq!(refs(&handles[1]), 2);

        // A closed set has already handed out every task.
        assert!(set.remove(&handles[0]).is_none());
        drop(retired);
        for task in &handles {
            assert_eq!(refs(task), 1);
        }
    }

    /// Teardown clearing a task mid-poll leaves the future to the poller, which
    /// completes the task whether a wake arrived before the clear or after it,
    /// and wherever the wake is recorded. A wake that the state records before
    /// the clear leaves the task `NOTIFIED` for the clear to mark, and one
    /// after it notifies a task already marked `CANCELLED`. One that the
    /// polling thread records leaves the state to the clear alone.
    #[test]
    fn test_clear_during_poll_is_finished_by_the_poller() {
        for (wake, wake_first) in Wake::ALL
            .into_iter()
            .flat_map(|wake| [(wake, false), (wake, true)])
        {
            let drops = Arc::new(AtomicUsize::new(0));
            let pool = pool();
            let set = Tasks::new(1);
            let mut ready = Ready::private();

            // The future clears its own task mid-poll, standing in for teardown
            // on another thread while this one is polling. It records the
            // lifecycle and the mark after each step, since the poll would
            // contain a failed assertion.
            let cell = Arc::new(Mutex::new(None::<Task>));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let task = insert(&set, &mut ready, &pool, {
                let guard = DropCount(drops.clone());
                let (cell, seen) = (cell.clone(), seen.clone());
                poll_fn(move |cx| {
                    let _ = &guard;
                    let observe = || {
                        let cell = cell.lock();
                        let task = cell.as_ref().unwrap();
                        let lifecycle = task.state.0.load(Ordering::Acquire) & LIFECYCLE;
                        seen.lock().push((lifecycle, cancelled(task)));
                    };
                    if wake_first {
                        wake.wake(cx);
                        observe();
                    }
                    cell.lock().as_ref().unwrap().clear();
                    observe();
                    if !wake_first {
                        wake.wake(cx);
                        observe();
                    }
                    Poll::<()>::Pending
                })
            });
            *cell.lock() = Some(task.clone());

            // The poller completes the task and drops the future, and a later
            // wake publishes nothing.
            let AfterPoll::Retire(retired) = ready.pop().unwrap().poll(set.id()) else {
                panic!("a task cleared during its poll must complete ({wake:?}, {wake_first})");
            };
            assert_eq!(drops.load(Ordering::Relaxed), 1);

            // Only a wake that the state records shows in the lifecycle, before
            // the clear's mark or beside it.
            let woken = match wake {
                Wake::Recorded => RUNNING,
                Wake::Owned | Wake::Foreign => NOTIFIED,
            };
            let expected = if wake_first {
                [(woken, false), (woken, true)]
            } else {
                [(RUNNING, true), (woken, true)]
            };
            assert_eq!(*seen.lock(), expected, "{wake:?}, {wake_first}");
            retire(&set, retired);
            task.wake_by_ref();
            assert!(scheduled(&pool).is_empty());
            cell.lock().take();
            assert_eq!(refs(&task), 1);
        }
    }

    /// The last two references, released at once on different threads, free the
    /// cell exactly once, after its future was dropped exactly once.
    #[test]
    fn test_concurrent_final_releases_free_the_cell_once() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pool = pool();
        let baseline = Arc::weak_count(&pool);
        let set = Tasks::new(1);
        let mut ready = Ready::private();
        let guard = DropCount(drops.clone());
        let task = insert(&set, &mut ready, &pool, async move {
            let _guard = guard;
            pending::<()>().await;
        });
        let waker = Waker::clone(&task.waker());
        assert!(matches!(
            ready.pop().unwrap().poll(set.id()),
            AfterPoll::Done
        ));

        // Clear the future and remove the set's entry, leaving the caller's
        // reference and the cloned waker's.
        task.clear();
        retire(&set, task.clone());
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(refs(&task), 2);

        // Release both references at once on different threads.
        let barrier = Arc::new(Barrier::new(2));
        let releaser = thread::spawn({
            let barrier = barrier.clone();
            move || {
                barrier.wait();
                drop(waker);
            }
        });
        barrier.wait();
        drop(task);
        releaser.join().unwrap();

        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::weak_count(&pool), baseline);
    }

    /// A waker left as the only reference to a completed task frees the cell
    /// when `wake` consumes it.
    #[test]
    fn test_wake_by_value_frees_a_completed_task() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pool = pool();
        let baseline = Arc::weak_count(&pool);
        let set = Tasks::new(1);
        let mut ready = Ready::private();
        let guard = DropCount(drops.clone());
        let task = insert(&set, &mut ready, &pool, async move {
            let _guard = guard;
        });
        let waker = Waker::clone(&task.waker());

        let AfterPoll::Retire(retired) = ready.pop().unwrap().poll(set.id()) else {
            panic!("ready future must complete");
        };
        retire(&set, retired);
        drop(task);
        assert_eq!(drops.load(Ordering::Relaxed), 1);

        // The waker holds the last reference, which its wake releases.
        waker.wake();
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::weak_count(&pool), baseline);
    }

    /// Completion and teardown free the cell after containing a destructor panic.
    #[test]
    fn test_panicking_destructor_releases_the_cell() {
        for complete in [false, true] {
            let drops = Arc::new(AtomicUsize::new(0));
            let pool = pool();
            let baseline = Arc::weak_count(&pool);
            let set = Tasks::new(1);
            let mut ready = Ready::private();
            let task = insert(
                &set,
                &mut ready,
                &pool,
                PanicsOnDrop {
                    complete,
                    drops: drops.clone(),
                },
            );
            let waker = Waker::clone(&task.waker());
            let outcome = ready.pop().unwrap().poll(set.id());

            if complete {
                // The ready future's destructor panics inside the poll.
                let AfterPoll::Retire(retired) = outcome else {
                    panic!("ready future must complete despite its destructor panic");
                };
                retire(&set, retired);
            } else {
                // Teardown clears the idle task and contains its destructor panic.
                assert!(matches!(outcome, AfterPoll::Done));
                for retired in set.teardown() {
                    assert!(Panics::contain(|| retired.clear()).is_none());
                }
            }

            // The future was dropped once, leaving the caller's and the
            // waker's references.
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert_eq!(refs(&task), 2);
            drop(task);

            // The last waker frees a cell whose future has already been dropped.
            waker.wake();
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert_eq!(Arc::weak_count(&pool), baseline);
        }
    }

    /// A future aligned beyond the cell's own alignment, which must not move
    /// once pinned, is polled and dropped at one aligned address, whether it
    /// completes or teardown clears it.
    #[test]
    fn test_over_aligned_future_is_polled_and_dropped_in_place() {
        let align = std::mem::align_of::<OverAligned>();
        assert!(align > std::mem::align_of::<CachePadded<()>>());
        for complete in [true, false] {
            let pool = pool();
            let set = Tasks::new(1);
            let mut ready = Ready::private();
            let addresses = Arc::new(Mutex::new(Vec::new()));
            let task = insert(
                &set,
                &mut ready,
                &pool,
                OverAligned {
                    remaining: AtomicUsize::new(if complete { 3 } else { usize::MAX }),
                    addresses: addresses.clone(),
                    _pinned: PhantomPinned,
                },
            );

            // Two polls leave the task idle, and each wake queues it again.
            for _ in 0..2 {
                assert!(matches!(
                    ready.pop().unwrap().poll(set.id()),
                    AfterPoll::Done
                ));
                task.wake_by_ref();
                queue(&mut ready, scheduled(&pool).pop().unwrap());
            }
            if complete {
                // The third poll completes the future, which drops in place.
                let AfterPoll::Retire(retired) = ready.pop().unwrap().poll(set.id()) else {
                    panic!("the third poll must complete");
                };
                retire(&set, retired);
            } else {
                // Teardown discards the queued runnable and drops the future in
                // place.
                ready.discard();

                for retired in set.teardown() {
                    retired.clear();
                }
            }

            // Every poll and the destructor saw the same aligned address.
            let addresses = addresses.lock();
            assert_eq!(addresses.len(), if complete { 4 } else { 3 });
            assert_eq!(addresses[0] % align, 0, "future is not aligned");
            assert!(
                addresses.iter().all(|address| *address == addresses[0]),
                "future moved: {addresses:?}"
            );
        }
    }
}

/// Loom models of the real task path, through cells, runnables, the waker
/// vtable, the pool's global queue, run queues, idle set and search count, and
/// the task set, then of the state word alone.
#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use super::{
        AfterPending, AfterPoll, CANCELLED, COMPLETE, LIFECYCLE, NOTIFIED, Panics, Pool, REF_ONE,
        REFS, Runnable, State, Task, Tasks, tests::queue,
    };
    use crate::iouring::{
        engine::park::Parker,
        sched::{
            idle::{
                Park, Searcher,
                tests::{WakePoint, clear_wake_hooks, on_wake_point},
            },
            pool::KICK,
            queue::{CAPACITY, Push},
            queues::Ready,
        },
    };
    use loom::{
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
    };
    use rstest::rstest;
    use std::{
        cell::Cell,
        future::{Future, poll_fn},
        rc::Rc,
        task::{Poll, Waker},
    };

    /// References counted in `state`.
    fn refs(state: &State) -> usize {
        (state.0.load(Ordering::Acquire) & REFS) / REF_ONE
    }

    /// A pool of `workers` workers with no runner, and the parker of each
    /// worker's word. Task headers hold a standard `Weak` to the pool, and
    /// every wake takes the global queue path.
    fn pool(workers: usize) -> (std::sync::Arc<Pool>, Vec<Parker>) {
        let (pool, parkers) = Pool::new(workers);
        (std::sync::Arc::new(pool), parkers)
    }

    /// [`pool`], over fake cache domains of `blocks` workers each, in worker
    /// order (see [`Pool::mapped`]).
    fn pool_mapped(blocks: &[usize]) -> (std::sync::Arc<Pool>, Vec<Parker>) {
        let (pool, parkers) = Pool::mapped(blocks);
        (std::sync::Arc::new(pool), parkers)
    }

    /// The parkers of a pool of `N` workers, in worker order.
    fn parker_array<const N: usize>(parkers: Vec<Parker>) -> [Parker; N] {
        parkers
            .try_into()
            .unwrap_or_else(|_| panic!("expected {N} parkers"))
    }

    /// Counts the drops of a future's captured state.
    struct DropCount(Arc<AtomicUsize>);

    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A future that completes once `signal` is set, counting its drop.
    fn signaled(
        signal: Arc<AtomicBool>,
        drops: &Arc<AtomicUsize>,
    ) -> impl Future<Output = ()> + Send + 'static {
        let guard = DropCount(drops.clone());
        poll_fn(move |_| {
            let _ = &guard;
            if signal.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }

    /// A future that never completes, counting its drop.
    fn pending(drops: &Arc<AtomicUsize>) -> impl Future<Output = ()> + Send + 'static {
        let guard = DropCount(drops.clone());
        poll_fn(move |_| {
            let _ = &guard;
            Poll::Pending
        })
    }

    /// Poll `runnable` as a worker does, polling again while wakes arrive
    /// during its polls, and remove the task from `set` once it completes.
    /// Returns whether it completed.
    fn run(set: &Tasks, runnable: Runnable) -> bool {
        let mut next = Some(runnable);
        while let Some(runnable) = next.take() {
            match runnable.poll(set.id()) {
                AfterPoll::Done => {}
                AfterPoll::Requeue(runnable) => next = Some(runnable),
                AfterPoll::Retire(task) => {
                    drop(set.remove(&task));
                    return true;
                }
            }
        }
        false
    }

    /// Tear down as worker zero does: close the set, close the pool to discard
    /// the global queue's runnables, then drain the set and clear each task.
    fn teardown(set: &Tasks, pool: &Pool) {
        set.close();
        pool.close();
        for task in set.drain(0) {
            Panics::contain(|| task.clear());
        }
    }

    /// Run `runnable` as a pool worker does, counting its task in `completed`
    /// if it completes. The worker that completes the last of `tasks` wakes
    /// every worker, so none waits forever.
    fn complete(
        pool: &Pool,
        set: &Tasks,
        runnable: Runnable,
        completed: &AtomicUsize,
        tasks: usize,
    ) {
        if run(set, runnable) && completed.fetch_add(1, Ordering::AcqRel) + 1 == tasks {
            for worker in 0..pool.workers() as u32 {
                pool.mailbox(worker).unparker.unpark();
            }
        }
    }

    /// Run worker `index` of `pool` until `tasks` tasks complete. `ready` and
    /// `parker` must own that worker's run queue and word, and every runnable
    /// must belong to `set`.
    ///
    /// The worker takes from its run queue, then from the global queue, and
    /// when both are empty searches and parks through the drive loop's
    /// `Searcher` methods. The model omits I/O, the root, and the global queue
    /// interval. A worker observes its word before it looks, and waits only
    /// while no notification moved it since. With `spin`, a worker that sees
    /// it moved runs again without arming, as an idle spin that sees it does.
    /// The worker that completes the last task wakes every worker, so none
    /// waits forever.
    #[allow(clippy::too_many_arguments)]
    fn work(
        pool: &Pool,
        set: &Tasks,
        ready: &mut Ready,
        parker: &Parker,
        index: u32,
        completed: &AtomicUsize,
        tasks: usize,
        spin: bool,
    ) {
        // Dropping the searcher on every return withdraws any live publication
        // and returns any held count, as at the end of the drive loop.
        let mut searcher = Searcher::new(pool, index);
        loop {
            if completed.load(Ordering::Acquire) == tasks {
                // Anything left is a stale runnable of a completed task.
                ready.discard();
                return;
            }
            let seen = parker.observe();
            let next = ready.pop().or_else(|| pool.take(ready));
            if let Some(runnable) = next {
                searcher.leave_search();
                complete(pool, set, runnable, completed, tasks);
                continue;
            }

            if searcher.search(ready) || searcher.publish_and_look(ready) {
                searcher.leave_search();
                continue;
            }
            if completed.load(Ordering::Acquire) == tasks {
                searcher.finish_park();
                continue;
            }
            if !spin || !parker.moved(seen) {
                parker.park(seen, None);
            }
            searcher.finish_park();
        }
    }

    /// Poll every runnable in `ready` as [`run`] does, without searching or
    /// parking, as a worker that only runs what its own run queue holds.
    fn drain(set: &Tasks, ready: &mut Ready) {
        while let Some(runnable) = ready.pop() {
            run(set, runnable);
        }
    }

    /// Run worker `index` of `pool` as [`work`] does, without spinning, until
    /// `stop` is set, then run what its run queue still holds. `ready` and
    /// `parker` must own that worker's run queue and word, and every runnable
    /// must belong to `set`.
    ///
    /// A model whose worker zero blocks until its peers have run stolen tasks
    /// ends its peer this way, through [`stop_peer`], once worker zero has
    /// resumed. The peer then counts no completions, and no worker notifies
    /// every other one, so loom explores the peer's turns against the handoff
    /// under test and not against the bookkeeping that ends the model.
    fn work_until(
        pool: &Pool,
        set: &Tasks,
        ready: &mut Ready,
        parker: &Parker,
        index: u32,
        stop: &AtomicBool,
    ) {
        // Dropping the searcher on return withdraws any live publication and
        // returns any held count, as at the end of the drive loop.
        let mut searcher = Searcher::new(pool, index);
        loop {
            if stop.load(Ordering::Acquire) {
                searcher.leave_search();
                drain(set, ready);
                return;
            }
            let seen = parker.observe();
            let next = ready.pop().or_else(|| pool.take(ready));
            if let Some(runnable) = next {
                searcher.leave_search();
                run(set, runnable);
                continue;
            }

            if searcher.search(ready) || searcher.publish_and_look(ready) {
                searcher.leave_search();
                continue;
            }
            if stop.load(Ordering::Acquire) {
                searcher.finish_park();
                continue;
            }
            parker.park(seen, None);
            searcher.finish_park();
        }
    }

    /// End worker `index` of `pool`, which runs [`work_until`] on `stop`. The
    /// worker may be parked, so the flag is set before it is notified.
    fn stop_peer(pool: &Pool, index: u32, stop: &AtomicBool) {
        stop.store(true, Ordering::Release);
        pool.mailbox(index).unparker.unpark();
    }

    /// A thread outside the pool wakes `tasks` idle tasks while `workers` pool
    /// workers run and park, exploring schedules with at most `bound`
    /// preemptions when given. The pusher never takes from the queue, so a push
    /// that no worker finds and no worker is woken for leaves every worker
    /// parked, and loom reports that as a deadlock. When `mapped`, each worker
    /// is homed alone in a fake cache domain (see [`Pool::mapped`]), so a push
    /// prefers worker one rather than the lowest published worker.
    fn foreign_pushes(
        workers: usize,
        tasks: usize,
        spin: bool,
        bound: Option<usize>,
        mapped: bool,
    ) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = bound;
        builder.check(move || {
            let (pool, mut parkers) = if mapped {
                pool_mapped(&vec![1; workers])
            } else {
                pool(workers)
            };
            let set = Arc::new(Tasks::new(workers));
            let signal = Arc::new(AtomicBool::new(false));
            let drops = Arc::new(AtomicUsize::new(0));
            let completed = Arc::new(AtomicUsize::new(0));
            let mut handles = Vec::new();
            let mut wakers = Vec::new();
            for _ in 0..tasks {
                let (task, runnable) = Task::new(
                    signaled(signal.clone(), &drops),
                    &set,
                    std::sync::Arc::downgrade(&pool),
                );
                assert!(set.insert(task.clone()).is_ok());
                assert!(!run(&set, runnable));
                wakers.push(Waker::clone(&task.waker()));
                handles.push(task);
            }

            let parker = parkers.remove(0);
            let pushing = thread::spawn(move || {
                signal.store(true, Ordering::Release);
                for waker in wakers {
                    waker.wake();
                }
            });
            let others: Vec<_> = parkers
                .into_iter()
                .zip(1..)
                .map(|(parker, index)| {
                    let pool = pool.clone();
                    let set = set.clone();
                    let completed = completed.clone();
                    thread::spawn(move || {
                        let mut ready = pool.queue(index).owner();
                        work(
                            &pool, &set, &mut ready, &parker, index, &completed, tasks, spin,
                        );
                    })
                })
                .collect();
            let mut ready = pool.queue(0).owner();
            work(&pool, &set, &mut ready, &parker, 0, &completed, tasks, spin);
            pushing.join().unwrap();
            for other in others {
                other.join().unwrap();
            }

            assert_eq!(drops.load(Ordering::Relaxed), tasks);
            for task in handles {
                assert_eq!(refs(&task.state), 1);
                drop(task);
            }
            assert_eq!(std::sync::Arc::weak_count(&pool), 0);
        });
    }

    /// A signal one task's poll raises and a blocked thread waits for.
    type Ran = Arc<(Mutex<bool>, Condvar)>;

    /// A future that completes on its first poll, raising `ran`.
    fn raising(ran: &Ran) -> impl Future<Output = ()> + Send + 'static {
        let ran = ran.clone();
        poll_fn(move |_| {
            *ran.0.lock().unwrap() = true;
            ran.1.notify_all();
            Poll::Ready(())
        })
    }

    /// Block until `ran` is raised.
    fn wait_ran(ran: &Ran) {
        let mut raised = ran.0.lock().unwrap();
        while !*raised {
            raised = ran.1.wait(raised).unwrap();
        }
    }

    /// Queues a runnable in the run queue of the worker of the given index, as
    /// [`Pool::enqueue`] or [`spawn_or_enqueue`] does.
    type Enqueue = fn(&Pool, &mut Ready, u32, Runnable);

    /// Queue `runnable` in `ready`, worker `index`'s run queue, as
    /// [`Pool::enqueue`] does.
    fn plain_enqueue(pool: &Pool, ready: &mut Ready, index: u32, runnable: Runnable) {
        pool.enqueue(ready, index, runnable);
    }

    /// Queue `runnable` in `ready` as a local spawn if `ready` is empty and as
    /// a local wake otherwise.
    ///
    /// Into an empty run queue it is queued marked through
    /// `Pool::enqueue_spawned`, so a thief can steal it alone. Otherwise it is
    /// queued unmarked through `Pool::enqueue`. A real spawn into a nonempty
    /// run queue goes to the global queue when the pool has more than one
    /// worker, so the helper simplifies such a spawn to a wake, which keeps the
    /// backlog in the run queue for the kicks and steals the models explore.
    fn spawn_or_enqueue(pool: &Pool, ready: &mut Ready, index: u32, runnable: Runnable) {
        if ready.is_empty() {
            pool.enqueue_spawned(ready, index, runnable);
        } else {
            pool.enqueue(ready, index, runnable);
        }
    }

    /// Create `tasks` tasks retained by `set` that each raise `ran` when
    /// polled.
    ///
    /// Each runnable goes into `ready` through `enqueue`, and every push that
    /// leaves [`KICK`] or more queued kicks. `ready` must own the run queue of
    /// `pool`'s worker of the index it comes with. Returns the tasks so the
    /// model can check their references at the end.
    fn enqueue_raising(
        pool: &std::sync::Arc<Pool>,
        set: &Tasks,
        (ready, index): (&mut Ready, u32),
        ran: &Ran,
        tasks: usize,
        enqueue: Enqueue,
    ) -> Vec<Task> {
        (0..tasks)
            .map(|_| {
                let (task, runnable) =
                    Task::new(raising(ran), set, std::sync::Arc::downgrade(pool));
                assert!(set.insert(task.clone()).is_ok());
                enqueue(pool, ready, index, runnable);
                task
            })
            .collect()
    }

    /// A stage two threads advance in turn with `reach`, each blocking in
    /// `await_stage` until the other has reached the stage it needs.
    type Gate = Arc<(Mutex<u8>, Condvar)>;

    /// Advance `gate` to `stage`.
    fn reach(gate: &Gate, stage: u8) {
        *gate.0.lock().unwrap() = stage;
        gate.1.notify_all();
    }

    /// Block until `gate` has reached `stage`.
    fn await_stage(gate: &Gate, stage: u8) {
        let mut current = gate.0.lock().unwrap();
        while *current < stage {
            current = gate.1.wait(current).unwrap();
        }
    }

    /// A count of the tasks whose polls have run, which a blocked thread
    /// waits on.
    type RanCount = Arc<(Mutex<usize>, Condvar)>;

    /// Block until at least `count` tasks have raised `ran`.
    fn wait_ran_count(ran: &RanCount, count: usize) {
        let mut raised = ran.0.lock().unwrap();
        while *raised < count {
            raised = ran.1.wait(raised).unwrap();
        }
    }

    /// Create `tasks` tasks retained by `set` that each complete on their
    /// first poll, counting it in `ran`, and in `runs` if given, which loom
    /// does not track. Their runnables go into `ready` unmarked, through
    /// `Pool::enqueue`. `ready` must own a run queue of `pool`. Returns the
    /// tasks so the model can check their references at the end.
    fn enqueue_counting(
        pool: &std::sync::Arc<Pool>,
        set: &Tasks,
        ready: &mut Ready,
        ran: &RanCount,
        runs: Option<&std::sync::Arc<std::sync::atomic::AtomicUsize>>,
        tasks: usize,
    ) -> Vec<Task> {
        (0..tasks)
            .map(|_| {
                let ran = ran.clone();
                let runs = runs.cloned();
                let future = poll_fn(move |_| {
                    if let Some(runs) = &runs {
                        runs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    *ran.0.lock().unwrap() += 1;
                    ran.1.notify_all();
                    Poll::Ready(())
                });
                let (task, runnable) = Task::new(future, set, std::sync::Arc::downgrade(pool));
                assert!(set.insert(task.clone()).is_ok());
                pool.enqueue(ready, 0, runnable);
                task
            })
            .collect()
    }

    /// A backlog behind a busy worker reaches a peer that is searching,
    /// parking, or parked when the push that queues [`KICK`] runnables kicks.
    ///
    /// Worker zero queues the backlog through `enqueue`. Blocking it until a
    /// stolen task runs makes a lost kick deadlock. With `drain_owner`, worker
    /// zero then runs only what its run queue still holds, while its peer goes
    /// on through its worker loop. Otherwise it resumes its own worker loop.
    fn backlog_behind_a_busy_worker(enqueue: Enqueue, bound: usize, drain_owner: bool) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(bound);
        builder.check(move || {
            let (pool, parkers) = pool(2);
            let [p0, p1] = parker_array(parkers);
            let set = Arc::new(Tasks::new(2));
            let completed = Arc::new(AtomicUsize::new(0));
            let ran: Ran = Arc::new((Mutex::new(false), Condvar::new()));

            let thief = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let completed = completed.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    work(&pool, &set, &mut ready, &p1, 1, &completed, KICK, false);
                }
            });

            // Worker zero queues the tasks in its own run queue, then blocks as
            // in a long poll until one of them has run, then runs what is left.
            let mut ready = pool.queue(0).owner();
            let handles = enqueue_raising(&pool, &set, (&mut ready, 0), &ran, KICK, enqueue);
            wait_ran(&ran);

            // A peer has already run a task. The owner drains its remainder
            // while its peer finishes its own work, or runs on as a worker.
            if drain_owner {
                while let Some(runnable) = ready.pop() {
                    complete(&pool, &set, runnable, &completed, KICK);
                }
            } else {
                work(&pool, &set, &mut ready, &p0, 0, &completed, KICK, false);
            }

            thief.join().unwrap();
            for task in handles {
                assert_eq!(refs(&task.state), 1);
            }
        });
    }

    /// A thief that offers a runnable it took alone before user code that
    /// waits for it reaches a peer that is searching, parking, or parked.
    ///
    /// Worker zero searches an empty pool, which takes a count unless its peer
    /// holds the only one, queues one runnable alone and without the spawn
    /// mark, records it as stolen, as a steal of one leaves it, and leaves the
    /// search. A lone runnable without the spawn mark is no stealable work, so
    /// that return wakes no one. Worker zero then offers it through
    /// `Pool::offer` and blocks, as a catch-up callback that waits for the
    /// stolen task, until that task has run. Only its peer can run it, so a
    /// lost offer leaves worker zero blocked and its peer parked, which loom
    /// reports as a deadlock.
    #[test]
    fn test_offered_stolen_runnable_reaches_a_parked_peer() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(|| {
            let (pool, parkers) = pool(2);
            let [_, p1] = parker_array(parkers);
            let set = Arc::new(Tasks::new(2));
            let stop = Arc::new(AtomicBool::new(false));
            let ran: Ran = Arc::new((Mutex::new(false), Condvar::new()));

            let peer = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let stop = stop.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    work_until(&pool, &set, &mut ready, &p1, 1, &stop);
                }
            });

            let mut ready = pool.queue(0).owner();
            let mut searcher = Searcher::new(&pool, 0);
            assert!(!searcher.search(&mut ready));
            let handles = enqueue_raising(&pool, &set, (&mut ready, 0), &ran, 1, plain_enqueue);
            ready.treat_queued_as_stolen();
            searcher.leave_search();
            pool.offer(&mut ready, 0);
            wait_ran(&ran);

            stop_peer(&pool, 1, &stop);
            peer.join().unwrap();
            for task in handles {
                assert_eq!(refs(&task.state), 1);
            }
        });
    }

    /// Offered runnables reach two peers even when the first blocks in its
    /// poll until the second has run, since a take returns each alone.
    ///
    /// Worker zero queues three runnables, records them as stolen, as a steal
    /// would, and offers them, then blocks until all three have run, as a
    /// callback that waits for them. The first blocks until the second has
    /// run. A take of two would queue the second behind the first, alone,
    /// where the other peer could not steal it, which loom reports as a
    /// deadlock.
    #[test]
    fn test_offered_runnables_waiting_on_each_other_reach_two_peers() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(1);
        builder.check(|| {
            let (pool, parkers) = pool(3);
            let [_, p1, p2] = parker_array(parkers);
            let set = Arc::new(Tasks::new(3));
            let stop = Arc::new(AtomicBool::new(false));
            let second: Ran = Arc::new((Mutex::new(false), Condvar::new()));
            let ran: RanCount = Arc::new((Mutex::new(0), Condvar::new()));

            // The first waits for the second, and each counts its run.
            let mut ready = pool.queue(0).owner();
            let handles: Vec<Task> = (0..3)
                .map(|index| {
                    let (second, ran) = (second.clone(), ran.clone());
                    let future = poll_fn(move |_| {
                        match index {
                            0 => wait_ran(&second),
                            1 => {
                                *second.0.lock().unwrap() = true;
                                second.1.notify_all();
                            }
                            _ => {}
                        }
                        *ran.0.lock().unwrap() += 1;
                        ran.1.notify_all();
                        Poll::Ready(())
                    });
                    let (task, runnable) =
                        Task::new(future, &set, std::sync::Arc::downgrade(&pool));
                    assert!(set.insert(task.clone()).is_ok());
                    queue(&mut ready, runnable);
                    task
                })
                .collect();
            ready.treat_queued_as_stolen();

            let peers: Vec<_> = [(1, p1), (2, p2)]
                .into_iter()
                .map(|(index, parker)| {
                    let pool = pool.clone();
                    let set = set.clone();
                    let stop = stop.clone();
                    thread::spawn(move || {
                        let mut ready = pool.queue(index).owner();
                        work_until(&pool, &set, &mut ready, &parker, index, &stop);
                    })
                })
                .collect();

            pool.offer(&mut ready, 0);
            wait_ran_count(&ran, 3);

            stop_peer(&pool, 1, &stop);
            stop_peer(&pool, 2, &stop);
            for peer in peers {
                peer.join().unwrap();
            }
            for task in handles {
                assert_eq!(refs(&task.state), 1);
            }
        });
    }

    /// The hand-on model through quiescence, at `bound` preemptions.
    ///
    /// Worker zero queues the backlog through `enqueue`. Worker one blocks in
    /// its long poll until a task has run, worker zero resumes its own worker
    /// loop after the handoff, and the workers run on until both tasks
    /// complete, when the last completion wakes every worker.
    fn kick_left_to_a_searcher(enqueue: Enqueue, bound: usize) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(bound);
        builder.check(move || {
            let (pool, parkers) = pool(3);
            let [p0, _p1, p2] = parker_array(parkers);
            let set = Arc::new(Tasks::new(3));
            let completed = Arc::new(AtomicUsize::new(0));
            let ran: Ran = Arc::new((Mutex::new(false), Condvar::new()));

            // Worker one searches, then starts a long poll. It returns its
            // count, runs whatever its search stole, and blocks until a task
            // has run.
            let searching = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let completed = completed.clone();
                let ran = ran.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    let _ = searcher.search(&mut ready);
                    searcher.leave_search();
                    while let Some(runnable) = ready.pop() {
                        complete(&pool, &set, runnable, &completed, KICK);
                    }
                    wait_ran(&ran);
                }
            });
            let parked = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let completed = completed.clone();
                move || {
                    let mut ready = pool.queue(2).owner();
                    work(&pool, &set, &mut ready, &p2, 2, &completed, KICK, false);
                }
            });

            // Worker zero queues both tasks, whose pushes race the searches and
            // the peer's publication, then blocks as in a long poll until one
            // of them has run.
            let mut ready = pool.queue(0).owner();
            let handles = enqueue_raising(&pool, &set, (&mut ready, 0), &ran, KICK, enqueue);
            wait_ran(&ran);

            // It then resumes its own worker loop until both tasks complete.
            searching.join().unwrap();
            work(&pool, &set, &mut ready, &p0, 0, &completed, KICK, false);
            parked.join().unwrap();
            for task in handles {
                assert_eq!(refs(&task.state), 1);
            }
        });
    }

    /// A push that claims a parking worker after it took a count to search
    /// ends its last look without a steal. The worker returns its kept count
    /// before a blocking poll, and that last return hands a kick the counts
    /// suppressed to a parked peer. The claim's notification may also arrive
    /// only after the worker ran on, and dropping the searcher returns the
    /// count as an unwind does. Worker zero holds `backlog` runnables queued
    /// without a kick: a lone one marked, as a spawn into an empty run queue
    /// queues it, or more unmarked, as wakes queue them.
    fn claim_after_search_cas(backlog: usize, delayed: bool, dropping: bool) {
        // The backlog and the task the push brings.
        let tasks = backlog + 1;

        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(move || {
            let (pool, parkers) = pool(4);
            let [p0, p1, _p2, p3] = parker_array(parkers);
            let set = Arc::new(Tasks::new(4));
            let completed = Arc::new(AtomicUsize::new(0));
            let ran: Ran = Arc::new((Mutex::new(false), Condvar::new()));
            let gate: Gate = Arc::new((Mutex::new(0), Condvar::new()));

            // Worker three parks before any backlog exists.
            let peer = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let completed = completed.clone();
                let gate = gate.clone();
                move || {
                    let mut ready = pool.queue(3).owner();
                    {
                        let mut searcher = Searcher::new(&pool, 3);
                        let seen = p3.observe();
                        assert_eq!(searcher.prepare_park(&ready), Park::Wait);
                        reach(&gate, 1);
                        p3.park(seen, None);
                        searcher.finish_park();
                        searcher.leave_search();
                    }
                    work(&pool, &set, &mut ready, &p3, 3, &completed, tasks, false);
                }
            });
            await_stage(&gate, 1);

            // Worker zero cannot drain this backlog until the blocking
            // poll below returns. Worker two is unavailable, with no
            // publication or count.
            let mut r0 = pool.queue(0).owner();
            for _ in 0..backlog {
                let (task, runnable) =
                    Task::new(raising(&ran), &set, std::sync::Arc::downgrade(&pool));
                assert!(set.insert(task).is_ok());
                let push = if backlog == 1 {
                    r0.push_marked(runnable)
                } else {
                    r0.push(runnable)
                };
                assert!(matches!(push, Push::Pushed(_)));
            }

            // The pushed task blocks in its poll until a stolen task
            // runs. With `delayed`, the push claims worker one and
            // holds its notification until the worker ran on.
            let wait = ran;
            let (task, runnable) = Task::new(
                poll_fn(move |_| {
                    wait_ran(&wait);
                    Poll::Ready(())
                }),
                &set,
                std::sync::Arc::downgrade(&pool),
            );
            assert!(set.insert(task).is_ok());
            let pushing = thread::spawn({
                let pool = pool.clone();
                let gate = gate.clone();
                move || {
                    await_stage(&gate, 2);
                    if delayed {
                        on_wake_point(WakePoint::AfterClaim, {
                            let gate = gate.clone();
                            move || {
                                reach(&gate, 3);
                                await_stage(&gate, 4);
                            }
                        });
                    }
                    assert!(pool.push(runnable).is_ok());
                    if !delayed {
                        reach(&gate, 3);
                    }
                }
            });

            // Once worker one takes its count, the push claims it, and
            // a kick finds a count held and leaves worker three parked.
            on_wake_point(WakePoint::BeforeParkSearch, {
                let pool = pool.clone();
                let gate = gate.clone();
                move || {
                    reach(&gate, 2);
                    await_stage(&gate, 3);
                    assert_eq!(pool.idle().search_count(), 2);
                    pool.idle().kick();
                    assert!(pool.idle().is_idle(3));
                }
            });

            // The claim ends worker one's last look before a steal,
            // leaving it one count.
            let mut r1 = pool.queue(1).owner();
            let mut searcher = Searcher::new(&pool, 1);
            let seen = p1.observe();
            assert!(searcher.publish_and_look(&mut r1));
            assert!(r1.is_empty(), "the claimed lap must not steal");
            assert!(!pool.idle().is_idle(1));
            assert!(pool.idle().is_idle(3));
            assert_eq!(pool.idle().search_count(), 1);
            assert_eq!(p1.moved(seen), !delayed);

            // Return the count before polling, as the drive loop does,
            // or through the destructor an unwind runs.
            if dropping {
                drop(searcher);
            } else {
                searcher.leave_search();
            }
            reach(&gate, 4);
            pushing.join().unwrap();

            // The blocking poll returns only once worker three, woken by
            // that return, ran a stolen task. Worker three can also take
            // the pushed task first and block in its poll instead, until
            // worker zero drains the backlog.
            if let Some(blocking) = pool.take(&mut r1) {
                assert!(r1.is_empty());
                complete(&pool, &set, blocking, &completed, tasks);
            }
            work(&pool, &set, &mut r0, &p0, 0, &completed, tasks, false);
            peer.join().unwrap();
            assert_eq!(completed.load(Ordering::Acquire), tasks);
            assert_eq!(pool.idle().search_count(), 0);
            assert!((0..4).all(|index| !pool.idle().is_idle(index)));
        });
    }

    /// A push from outside the pool racing a worker's park, waiting or
    /// spinning, is never lost.
    #[test]
    fn test_foreign_push_racing_a_park_is_never_lost() {
        for spin in [false, true] {
            foreign_pushes(1, 1, spin, None, false);
        }
    }

    /// A push from outside the pool racing two workers' parks is never lost,
    /// whichever worker it wakes and whichever takes it. With a worker map,
    /// the push prefers worker one, unless its word shows an armed wait while
    /// worker zero's does not, and claims worker zero when worker one is not
    /// published.
    #[rstest]
    #[case::waiting(false)]
    #[case::spinning(true)]
    fn test_foreign_push_racing_two_parks_is_never_lost(
        #[case] spin: bool,
        #[values(false, true)] mapped: bool,
    ) {
        foreign_pushes(2, 1, spin, Some(3), mapped);
    }

    /// A pair pushed from outside the pool racing two workers' parks is never
    /// lost, and each runnable runs once. The pusher runs neither, so a lost
    /// wake leaves both workers parked with work queued, which loom reports
    /// as a deadlock. With a worker map that homes worker two alone in the
    /// pusher's domain, the pair prefers worker two over worker one, unless
    /// worker two's word shows an armed wait while worker one's does not, and
    /// a wake that finds worker two unpublished claims worker one.
    #[rstest]
    fn test_pair_racing_two_parks_is_never_lost(#[values(false, true)] mapped: bool) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(move || {
            let (pool, mut parkers) = if mapped {
                pool_mapped(&[2, 1])
            } else {
                pool(3)
            };
            parkers.remove(0);
            let set = Arc::new(Tasks::new(3));
            let completed = Arc::new(AtomicUsize::new(0));
            let peers: Vec<_> = parkers
                .into_iter()
                .zip(1..)
                .map(|(parker, index)| {
                    let (pool, set, completed) = (pool.clone(), set.clone(), completed.clone());
                    thread::spawn(move || {
                        let mut ready = pool.queue(index).owner();
                        work(
                            &pool, &set, &mut ready, &parker, index, &completed, 2, false,
                        );
                    })
                })
                .collect();

            let (first_task, first) = Task::new(async {}, &set, std::sync::Arc::downgrade(&pool));
            let (second_task, second) = Task::new(async {}, &set, std::sync::Arc::downgrade(&pool));
            assert!(set.insert(first_task.clone()).is_ok());
            assert!(set.insert(second_task.clone()).is_ok());
            pool.inject_pair(first, second, None);

            for peer in peers {
                peer.join().unwrap();
            }
            assert_eq!(completed.load(Ordering::Relaxed), 2);
            assert_eq!(refs(&first_task.state), 1);
            assert_eq!(refs(&second_task.state), 1);
            assert_eq!(pool.idle().search_count(), 0);
            assert!(!pool.has_global());
        });
    }

    /// Successive pushes from outside the pool racing a worker's takes and park
    /// are never lost. A take never hides a later push from the worker.
    #[test]
    fn test_successive_foreign_pushes_racing_a_take_are_never_lost() {
        foreign_pushes(1, 2, false, Some(3), false);
    }

    /// The backlog model with the backlog queued as wakes queue it, at three
    /// preemptions.
    ///
    /// Worker zero resumes its own worker loop once a peer ran a task.
    #[test]
    fn test_backlog_behind_a_busy_worker_is_stolen() {
        backlog_behind_a_busy_worker(plain_enqueue, 3, false);
    }

    /// The backlog model with the backlog queued through [`spawn_or_enqueue`],
    /// at four preemptions.
    ///
    /// A runnable pushed into an empty run queue is queued marked, so a thief
    /// can also steal it alone, before the second push or after a steal emptied
    /// the queue. A thief queues what it steals unmarked, so a stolen lone
    /// runnable cannot be stolen again. After a peer runs a task, the owner
    /// drains its queue.
    #[test]
    fn test_backlog_behind_a_busy_worker_is_stolen_with_lone_steals() {
        backlog_behind_a_busy_worker(spawn_or_enqueue, 4, true);
    }

    /// Returning the last search count hands a suppressed kick to a parked
    /// peer, even when the former searcher blocks in a long poll.
    ///
    /// A lost handoff leaves worker zero blocked and its peer parked, which
    /// loom reports as a deadlock.
    #[test]
    fn test_kick_left_to_a_searcher_is_handed_on() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(|| {
            let (pool, parkers) = pool(3);
            let [_p0, _p1, p2] = parker_array(parkers);
            let set = Arc::new(Tasks::new(3));
            let stop = Arc::new(AtomicBool::new(false));
            let ran: Ran = Arc::new((Mutex::new(false), Condvar::new()));

            // Worker one searches, then starts a long poll. It returns its
            // count, runs whatever its search stole, and does nothing more, as
            // a worker blocked in that poll.
            let searching = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    let _ = searcher.search(&mut ready);
                    searcher.leave_search();
                    drain(&set, &mut ready);
                }
            });

            let parked = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let stop = stop.clone();
                move || {
                    let mut ready = pool.queue(2).owner();
                    work_until(&pool, &set, &mut ready, &p2, 2, &stop);
                }
            });

            // Both pushes race the searches and the peer's publication.
            let mut ready = pool.queue(0).owner();
            let handles = enqueue_raising(&pool, &set, (&mut ready, 0), &ran, KICK, plain_enqueue);
            wait_ran(&ran);

            // It then ends its peer and runs what is left.
            searching.join().unwrap();
            stop_peer(&pool, 2, &stop);
            parked.join().unwrap();
            drain(&set, &mut ready);

            for task in handles {
                assert_eq!(refs(&task.state), 1);
            }
        });
    }

    /// The hand-on model through quiescence with the backlog queued through
    /// [`spawn_or_enqueue`], at one preemption.
    ///
    /// A searcher can also steal a lone runnable queued marked into an empty
    /// run queue, and its count's return must still hand the kick on to the
    /// parked peer.
    #[test]
    fn test_kick_left_to_a_searcher_is_handed_on_with_lone_steals() {
        kick_left_to_a_searcher(spawn_or_enqueue, 1);
    }

    /// The hand-on model through quiescence with the backlog queued as wakes
    /// queue it, at one preemption.
    ///
    /// `test_kick_left_to_a_searcher_is_handed_on` explores the handoff itself
    /// at two preemptions.
    #[test]
    fn test_kick_left_to_a_searcher_is_handed_on_through_quiescence() {
        kick_left_to_a_searcher(plain_enqueue, 1);
    }

    /// The claim model with a backlog of [`KICK`] runnables, queued unmarked.
    #[rstest]
    #[case::prompt_return(false, false)]
    #[case::prompt_drop(false, true)]
    #[case::delayed_return(true, false)]
    #[case::delayed_drop(true, true)]
    fn test_claim_after_search_cas_hands_on_before_a_blocking_poll(
        #[case] delayed: bool,
        #[case] dropping: bool,
    ) {
        claim_after_search_cas(KICK, delayed, dropping);
    }

    /// The claim model with a lone runnable, queued marked, as its backlog.
    ///
    /// The claimed look took its count for that runnable, which the peer that
    /// the last return wakes then steals.
    #[rstest]
    #[case::prompt_return(false, false)]
    #[case::prompt_drop(false, true)]
    #[case::delayed_return(true, false)]
    #[case::delayed_drop(true, true)]
    fn test_claim_after_search_cas_hands_on_a_lone_runnable_before_a_blocking_poll(
        #[case] delayed: bool,
        #[case] dropping: bool,
    ) {
        claim_after_search_cas(1, delayed, dropping);
    }

    /// A parker that returns the last search count and runs because the
    /// global queue has work hands the count on, so a parked peer still runs
    /// the work that workers blocked in long polls wait for.
    #[test]
    fn test_run_after_the_last_count_wakes_a_parked_peer() {
        // One more than a run queue holds, so the last push overflows.
        const TASKS: usize = CAPACITY + 1;

        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(|| {
            let (pool, parkers) = pool(4);
            let [_p0, p1, _p2, p3] = parker_array(parkers);
            let set = Arc::new(Tasks::new(4));
            let completed = Arc::new(AtomicUsize::new(0));
            let ran: Ran = Arc::new((Mutex::new(false), Condvar::new()));
            let gate: Gate = Arc::new((Mutex::new(0), Condvar::new()));

            // Worker one parks with nothing queued anywhere, then runs once
            // the other workers have set up their state.
            let peer = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let completed = completed.clone();
                let gate = gate.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    {
                        let mut searcher = Searcher::new(&pool, 1);
                        let seen = p1.observe();
                        assert_eq!(searcher.prepare_park(&ready), Park::Wait);
                        reach(&gate, 1);

                        p1.park(seen, None);
                        await_stage(&gate, 2);
                        searcher.finish_park();
                        searcher.leave_search();
                    }

                    work(&pool, &set, &mut ready, &p1, 1, &completed, TASKS, false);
                }
            });

            // This thread plays workers zero, two, and three. Worker zero
            // parks, and worker two searches, finds nothing, and keeps its
            // count.
            await_stage(&gate, 1);
            let mut r0 = pool.queue(0).owner();
            let mut r2 = pool.queue(2).owner();
            let mut r3 = pool.queue(3).owner();
            let mut zero = Searcher::new(&pool, 0);
            let mut two = Searcher::new(&pool, 2);
            assert_eq!(zero.prepare_park(&r0), Park::Wait);
            assert!(!two.search(&mut r2));

            // Worker three overflows. Its kicks see worker two's count, and
            // the overflow's push claims only worker zero.
            let handles = enqueue_raising(&pool, &set, (&mut r3, 3), &ran, TASKS, spawn_or_enqueue);

            // Worker zero resumes with the claim's count, takes one runnable,
            // and returns the count. Worker two still holds one, so it is not
            // the last.
            zero.finish_park();
            let first_zero = pool.take(&mut r0).unwrap();
            zero.leave_search();
            assert!(r0.is_empty());

            // Worker two returns the last count, sees the global queue, runs,
            // and takes one runnable.
            assert_eq!(two.prepare_park(&r2), Park::Run);
            two.leave_search();
            let first_two = pool.take(&mut r2).unwrap();
            assert!(r2.is_empty());
            drop((zero, two));
            reach(&gate, 2);

            // Workers zero, two, and three block in long polls until a task has
            // run, and only worker one is left to run one.
            wait_ran(&ran);
            complete(&pool, &set, first_zero, &completed, TASKS);
            complete(&pool, &set, first_two, &completed, TASKS);
            work(&pool, &set, &mut r3, &p3, 3, &completed, TASKS, false);
            peer.join().unwrap();

            assert_eq!(completed.load(Ordering::Acquire), TASKS);

            for task in handles {
                assert_eq!(refs(&task.state), 1);
            }
        });
    }

    /// Exiting after idle publication, racing a foreign claim, leaves no idle
    /// bit or search count. Pool destruction checks both are restored.
    #[test]
    fn test_exit_racing_a_claim_restores_the_idle_state() {
        loom::model(|| {
            let (pool, _parkers) = pool(2);
            let set = Tasks::new(2);
            let drops = Arc::new(AtomicUsize::new(0));
            let (task, runnable) =
                Task::new(pending(&drops), &set, std::sync::Arc::downgrade(&pool));
            assert!(set.insert(task).is_ok());
            let pushing = thread::spawn({
                let pool = pool.clone();
                move || assert!(pool.push(runnable).is_ok())
            });
            {
                let ready = pool.queue(1).owner();
                let mut searcher = Searcher::new(&pool, 1);
                let _ = searcher.prepare_park(&ready);
            }
            pushing.join().unwrap();
            teardown(&set, &pool);
            assert_eq!(drops.load(Ordering::Relaxed), 1);
        });
    }

    /// A searcher's released claim reaches the last count return's fence
    /// through its release of the count. Peers must run two of three queued
    /// tasks before their owner resumes. Schedules where worker one steals one
    /// and returns a nonfinal count require worker two to find the remaining
    /// backlog, rather than park after observing a stale claim. A lost handoff
    /// leaves the owner blocked and loom reports a deadlock. Pushes and scans
    /// retain their concurrent queue publication. The model fails if no
    /// execution has worker one take only the oldest runnable, before worker
    /// two took any, and return a nonfinal count while worker two has run
    /// none.
    #[test]
    fn test_search_return_publishes_the_steal_to_the_last_return() {
        /// Backlog requiring more progress than one half-backlog steal.
        const TASKS: usize = KICK + 1;
        /// Set by an execution that reaches the schedule above. Loom tracks
        /// neither it nor the record of the oldest task and of the runs, so
        /// they add no executions.
        static REACHED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        REACHED.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(|| {
            let (pool, parkers) = pool(3);
            let [_p0, _p1, p2] = parker_array(parkers);
            let set = Arc::new(Tasks::new(3));
            let stop = Arc::new(AtomicBool::new(false));
            let ran: RanCount = Arc::new((Mutex::new(0), Condvar::new()));
            let gate: Gate = Arc::new((Mutex::new(0), Condvar::new()));
            let oldest = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let runs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

            // An empty search takes a count, held across the pushes so their
            // kicks are left to it. This worker then scans once more, runs
            // whatever it stole, and leaves.
            let thief = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let gate = gate.clone();
                let oldest = oldest.clone();
                let runs = runs.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    assert!(!searcher.search(&mut ready));
                    reach(&gate, 1);
                    await_stage(&gate, 2);
                    let _ = searcher.search(&mut ready);

                    // Loom runs every model thread on one OS thread, so the
                    // hook would also run for another worker's last return.
                    // None can return the last count while this one holds a
                    // count, and this one reaches no loom operation between
                    // its return and clearing the hook, so the hook runs only
                    // if this return is the last.
                    let last = Rc::new(Cell::new(false));
                    on_wake_point(WakePoint::LastSearchReturn, {
                        let last = last.clone();
                        move || last.set(true)
                    });
                    // Before this return only worker two can have run a task.
                    let unran = runs.load(std::sync::atomic::Ordering::Relaxed) == 0;
                    searcher.leave_search();
                    clear_wake_hooks();

                    // Run what the steal took, counting it. Steals take from
                    // the head, so a steal that took the oldest task first
                    // came before any of worker two's.
                    let mut first = false;
                    let mut taken = 0;
                    while let Some(runnable) = ready.pop() {
                        first |= taken == 0
                            && runnable.0.as_ptr().addr().get()
                                == oldest.load(std::sync::atomic::Ordering::Relaxed);
                        run(&set, runnable);
                        taken += 1;
                    }
                    if first && unran && taken == 1 && !last.get() {
                        REACHED.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            });
            let parked = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let stop = stop.clone();
                move || {
                    let mut ready = pool.queue(2).owner();
                    work_until(&pool, &set, &mut ready, &p2, 2, &stop);
                }
            });

            // Worker zero queues the tasks while worker one holds its count,
            // then blocks as in a long poll until two have run.
            await_stage(&gate, 1);
            let mut ready = pool.queue(0).owner();
            let handles = enqueue_counting(&pool, &set, &mut ready, &ran, Some(&runs), TASKS);
            oldest.store(
                handles[0].as_ptr().addr().get(),
                std::sync::atomic::Ordering::Relaxed,
            );
            reach(&gate, 2);
            wait_ran_count(&ran, TASKS - 1);

            // It then ends its peer and runs what is left.
            thief.join().unwrap();
            stop_peer(&pool, 2, &stop);
            parked.join().unwrap();
            drain(&set, &mut ready);
            for task in handles {
                assert_eq!(refs(&task.state), 1);
            }
        });
        assert!(
            REACHED.load(std::sync::atomic::Ordering::Relaxed),
            "no execution had worker one take only the oldest runnable and return a nonfinal count"
        );
    }

    /// The publication model through quiescence, at one preemption, with a
    /// backlog of four, of which one steal can take two. Worker zero resumes
    /// its own worker loop once three tasks have run, and the workers run on
    /// until all four complete, when the last completion wakes every worker.
    /// The model above explores the publication itself at two preemptions.
    #[test]
    fn test_search_return_publishes_the_steal_to_the_last_return_through_quiescence() {
        /// Backlog whose half is a steal of two.
        const TASKS: usize = 2 * KICK;
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(1);
        builder.check(|| {
            let (pool, parkers) = pool(3);
            let [p0, _p1, p2] = parker_array(parkers);
            let set = Arc::new(Tasks::new(3));
            let completed = Arc::new(AtomicUsize::new(0));
            let ran: RanCount = Arc::new((Mutex::new(0), Condvar::new()));
            let gate: Gate = Arc::new((Mutex::new(0), Condvar::new()));

            // An empty search takes a count, held across the pushes so their
            // kicks are left to it. This worker then scans once more, runs
            // whatever it stole, and leaves.
            let thief = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let completed = completed.clone();
                let gate = gate.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    assert!(!searcher.search(&mut ready));
                    reach(&gate, 1);
                    await_stage(&gate, 2);
                    let _ = searcher.search(&mut ready);
                    searcher.leave_search();
                    while let Some(runnable) = ready.pop() {
                        complete(&pool, &set, runnable, &completed, TASKS);
                    }
                }
            });
            let parked = thread::spawn({
                let pool = pool.clone();
                let set = set.clone();
                let completed = completed.clone();
                move || {
                    let mut ready = pool.queue(2).owner();
                    work(&pool, &set, &mut ready, &p2, 2, &completed, TASKS, false);
                }
            });

            // Worker zero queues the tasks while worker one holds its count,
            // then blocks as in a long poll until three have run.
            await_stage(&gate, 1);
            let mut ready = pool.queue(0).owner();
            let handles = enqueue_counting(&pool, &set, &mut ready, &ran, None, TASKS);
            reach(&gate, 2);
            wait_ran_count(&ran, TASKS - 1);

            // It then resumes its own worker loop until every task completes.
            thief.join().unwrap();
            work(&pool, &set, &mut ready, &p0, 0, &completed, TASKS, false);
            parked.join().unwrap();
            for task in handles {
                assert_eq!(refs(&task.state), 1);
            }
        });
    }

    /// A foreign wake racing the poll path, by value or by reference, is never
    /// lost, even one that finds the task already notified by an earlier wake
    /// from the same thread. The task completes in a poll its runnable runs,
    /// first or requeued, or in the poll of a runnable a wake pushes into the
    /// global queue. No reference leaks.
    #[test]
    fn test_foreign_wake_racing_the_poll_path_is_never_lost() {
        for by_value in [false, true] {
            loom::model(move || {
                let (pool, _parkers) = pool(1);
                let set = Tasks::new(1);
                let signal = Arc::new(AtomicBool::new(false));
                let drops = Arc::new(AtomicUsize::new(0));
                let (task, runnable) = Task::new(
                    signaled(signal.clone(), &drops),
                    &set,
                    std::sync::Arc::downgrade(&pool),
                );
                assert!(set.insert(task.clone()).is_ok());
                let waker = Waker::clone(&task.waker());

                // Another thread wakes the task, then signals the future and
                // wakes it again, while this one polls.
                let waking = thread::spawn(move || {
                    waker.wake_by_ref();
                    signal.store(true, Ordering::Release);
                    if by_value {
                        waker.wake();
                    } else {
                        waker.wake_by_ref();
                    }
                });
                let mut completed = run(&set, runnable);
                waking.join().unwrap();

                // A wake that found the task idle pushed a runnable into the global
                // queue.
                while let Some(runnable) = pool.pop() {
                    assert!(!completed, "a completed task received a runnable");
                    completed = run(&set, runnable);
                }
                assert!(completed, "wake lost");
                assert_eq!(drops.load(Ordering::Relaxed), 1);

                // Only this reference remains, and it frees the cell.
                assert_eq!(refs(&task.state), 1);
                drop(task);
                assert_eq!(std::sync::Arc::weak_count(&pool), 0);
            });
        }
    }

    /// Teardown racing a foreign wake drops the future once, whether the
    /// wake's runnable reaches the open global queue or the closed one, or the
    /// wake finds the task already cleared. Whichever reference goes last
    /// frees the cell, the consuming waker's included.
    #[test]
    fn test_teardown_racing_a_foreign_wake_disposes_of_the_task_once() {
        loom::model(|| {
            let (pool, _parkers) = pool(1);
            let set = Tasks::new(1);
            let drops = Arc::new(AtomicUsize::new(0));
            let (task, runnable) =
                Task::new(pending(&drops), &set, std::sync::Arc::downgrade(&pool));

            // The set takes the only `Task`, so the waker's reference can be
            // the last.
            let waker = Waker::clone(&task.waker());
            assert!(set.insert(task).is_ok());

            // The first poll leaves the task idle, so the wake publishes a
            // runnable unless teardown has already cleared the task.
            assert!(!run(&set, runnable));
            let waking = thread::spawn(move || waker.wake());
            teardown(&set, &pool);
            waking.join().unwrap();

            // Every reference is gone, so the cell freed its pool handle.
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert_eq!(std::sync::Arc::weak_count(&pool), 0);
        });
    }

    /// A registration racing teardown disposes of its task once: the drain
    /// clears a task the set retained, wherever its first runnable is, and the
    /// caller clears a task the closed set refused. No reference leaks.
    #[test]
    fn test_registration_racing_teardown_disposes_of_the_task_once() {
        loom::model(|| {
            let (pool, _parkers) = pool(1);
            let set = Arc::new(Tasks::new(1));
            let drops = Arc::new(AtomicUsize::new(0));
            let registering = thread::spawn({
                let set = set.clone();
                let pool = std::sync::Arc::downgrade(&pool);
                let future = pending(&drops);
                move || {
                    if let Err(task) = Task::register(future, &set, pool) {
                        task.clear();
                    }
                }
            });
            teardown(&set, &pool);
            registering.join().unwrap();

            // Every reference is gone, so the cell freed its pool handle.
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert_eq!(std::sync::Arc::weak_count(&pool), 0);
        });
    }

    /// Teardown on another thread, racing the poll path of a task that wakes
    /// itself once, by reference, which its thread records, or by value, which
    /// the state records, never touches the future during a poll and drops it
    /// once: the drain's clear when no poll runs, the poller when the clear
    /// finds its poll running, with or without a wake recorded. Only the set
    /// and the poller's runnable keep references across polls, and the by-value
    /// arm briefly holds a cloned waker's reference, which its wake consumes.
    /// Whichever reference goes last frees the cell.
    #[test]
    fn test_teardown_racing_the_poll_path_drops_the_future_once() {
        for by_value in [false, true] {
            loom::model(move || {
                let (pool, _parkers) = pool(1);
                let set = Arc::new(Tasks::new(1));
                let drops = Arc::new(AtomicUsize::new(0));
                let guard = DropCount(drops.clone());
                let mut woken = false;
                let future = poll_fn(move |cx| {
                    let _ = &guard;
                    if !woken {
                        woken = true;
                        if by_value {
                            let waker = cx.waker().clone();
                            waker.wake();
                        } else {
                            cx.waker().wake_by_ref();
                        }
                    }
                    Poll::<()>::Pending
                });
                let (task, runnable) = Task::new(future, &set, std::sync::Arc::downgrade(&pool));
                assert!(set.insert(task).is_ok());

                let tearing_down = thread::spawn({
                    let set = set.clone();
                    let pool = pool.clone();
                    move || teardown(&set, &pool)
                });
                run(&set, runnable);
                tearing_down.join().unwrap();

                // Every reference is gone, so the cell freed its pool handle.
                assert_eq!(drops.load(Ordering::Relaxed), 1);
                assert_eq!(std::sync::Arc::weak_count(&pool), 0);
            });
        }
    }

    /// A poll that wakes its own task, which its thread records, racing a wake
    /// from another thread, which the state records, loses neither and polls
    /// the task with one runnable at a time. The first poll stays pending, so
    /// its end always requeues its runnable. The task completes in a later poll
    /// that its runnable runs, or in the poll of a runnable the foreign wake
    /// pushes into the global queue. No reference leaks.
    #[test]
    fn test_self_wake_racing_a_foreign_wake_is_never_lost() {
        for by_value in [false, true] {
            loom::model(move || {
                let (pool, _parkers) = pool(1);
                let set = Tasks::new(1);
                let signal = Arc::new(AtomicBool::new(false));
                let drops = Arc::new(AtomicUsize::new(0));
                let polls = Arc::new(AtomicUsize::new(0));

                // The first poll wakes its own task and stays pending, whatever
                // the signal says. Every later poll completes once the signal
                // is set.
                let future = poll_fn({
                    let (signal, polls) = (signal.clone(), polls.clone());
                    let guard = DropCount(drops.clone());
                    move |cx| {
                        let _ = &guard;
                        if polls.fetch_add(1, Ordering::Relaxed) == 0 {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        if signal.load(Ordering::Acquire) {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    }
                });
                let (task, runnable) = Task::new(future, &set, std::sync::Arc::downgrade(&pool));
                assert!(set.insert(task.clone()).is_ok());
                let waker = Waker::clone(&task.waker());

                // Another thread signals the future and wakes it while this one
                // polls.
                let waking = thread::spawn(move || {
                    signal.store(true, Ordering::Release);
                    if by_value {
                        waker.wake();
                    } else {
                        waker.wake_by_ref();
                    }
                });
                let mut completed = run(&set, runnable);
                waking.join().unwrap();

                // The first poll's own wake requeued its runnable, so the task
                // was polled again whatever the other thread did.
                assert!(polls.load(Ordering::Relaxed) >= 2, "self-wake lost");

                // A wake that found the task idle pushed a runnable into the global
                // queue.
                while let Some(runnable) = pool.pop() {
                    assert!(!completed, "a completed task received a runnable");
                    completed = run(&set, runnable);
                }
                assert!(completed, "wake lost");
                assert!(
                    polls.load(Ordering::Relaxed) <= 3,
                    "a wake was polled twice"
                );
                assert_eq!(drops.load(Ordering::Relaxed), 1);

                // Only this reference remains, and it frees the cell.
                assert_eq!(refs(&task.state), 1);
                drop(task);
                assert_eq!(std::sync::Arc::weak_count(&pool), 0);
            });
        }
    }

    /// The exchange that ends a pending poll publishes what the poll wrote to
    /// the next poll, on another worker, also when the poll woke its own task
    /// and that wake, recorded on its thread, made no exchange.
    ///
    /// The other worker learns that the first poll began, from before its
    /// write, and nothing later from that thread. It claims the next poll
    /// through the state alone and must then read the write, though the write
    /// and the read are both relaxed. A schedule in which it comes before the
    /// first poll has ended claims nothing.
    #[test]
    fn test_self_woken_poll_publishes_its_writes_to_the_next_poll() {
        loom::model(|| {
            let (pool, _parkers) = pool(1);
            let set = Tasks::new(1);
            let drops = Arc::new(AtomicUsize::new(0));
            let payload = Arc::new(AtomicUsize::new(0));
            let began: Ran = Arc::new((Mutex::new(false), Condvar::new()));

            // The poll raises `began`, then writes, wakes its own task, and
            // stays pending.
            let future = poll_fn({
                let (payload, began) = (payload.clone(), began.clone());
                let guard = DropCount(drops.clone());
                move |cx| {
                    let _ = &guard;
                    *began.0.lock().unwrap() = true;
                    began.1.notify_all();
                    payload.store(1, Ordering::Relaxed);
                    cx.waker().wake_by_ref();
                    Poll::<()>::Pending
                }
            });
            let (task, runnable) = Task::new(future, &set, std::sync::Arc::downgrade(&pool));
            assert!(set.insert(task.clone()).is_ok());

            // The other worker claims the next poll if the first has ended,
            // reads what it wrote, and ends its own poll idle, which releases
            // the reference of the runnable it polled with.
            let peer = thread::spawn({
                let task = task.clone();
                move || {
                    wait_ran(&began);
                    if !task.state.start_poll() {
                        return false;
                    }
                    assert_eq!(
                        payload.load(Ordering::Relaxed),
                        1,
                        "the poll's write was not published"
                    );
                    assert!(matches!(
                        task.state.finish_pending(false),
                        AfterPending::Done
                    ));
                    true
                }
            });

            // The poll's own wake requeues its runnable.
            let AfterPoll::Requeue(runnable) = runnable.poll(set.id()) else {
                panic!("self-woken pending poll must requeue");
            };
            if peer.join().unwrap() {
                // The other worker polled with this runnable's right and
                // released its reference.
                std::mem::forget(runnable);
            } else {
                // The task stays queued until teardown clears it.
                runnable.discard();
            }

            teardown(&set, &pool);
            assert_eq!(drops.load(Ordering::Relaxed), 1);

            // Only this reference remains, and it frees the cell.
            assert_eq!(refs(&task.state), 1);
            drop(task);
            assert_eq!(std::sync::Arc::weak_count(&pool), 0);
        });
    }

    /// A wake by reference that the state records, racing teardown's clear of a
    /// task whose poll is running, publishes nothing whichever lands first: the
    /// wake before the clear, which then marks a notified task, or after it, on
    /// a task already marked. Either way the clear leaves the future to the
    /// poller, whose pending poll ends cancelled, the references stay as they
    /// were, and completing makes the task terminal.
    #[test]
    fn test_wake_racing_clear_of_a_running_task_leaves_the_future_to_the_poller() {
        loom::model(|| {
            let state = Arc::new(State::new());
            assert!(state.start_poll());

            let wake = thread::spawn({
                let state = Arc::clone(&state);
                move || state.notify_by_ref()
            });
            assert!(!state.clear());
            assert!(
                !wake.join().unwrap(),
                "a wake during a poll published a runnable"
            );

            // Whichever landed first, the state recorded the wake and the clear
            // marked the task.
            assert_eq!(
                state.0.load(Ordering::Relaxed) & (LIFECYCLE | CANCELLED),
                NOTIFIED | CANCELLED
            );

            // The poll returns pending. The clear decides its end, whether or
            // not the wake was recorded.
            assert!(matches!(
                state.finish_pending(false),
                AfterPending::Complete
            ));
            assert_eq!(refs(&state), 2);
            state.complete();
            assert_eq!(
                state.0.load(Ordering::Relaxed) & (LIFECYCLE | CANCELLED),
                COMPLETE
            );
            assert_eq!(refs(&state), 2);

            // Nothing polls, wakes, or clears the task again.
            assert!(!state.start_poll());
            assert!(!state.notify_by_ref());
            assert!(!state.clear());
        });
    }

    /// A wake racing teardown of an idle task leaves no runnable that can poll
    /// it.
    #[test]
    fn test_wake_racing_clear_of_an_idle_task_leaves_nothing_to_poll() {
        loom::model(|| {
            let state = Arc::new(State::new());
            assert!(state.start_poll());
            assert!(matches!(state.finish_pending(false), AfterPending::Done));

            let wake = thread::spawn({
                let state = Arc::clone(&state);
                move || state.notify_by_ref()
            });
            assert!(state.clear());
            let _ = wake.join().unwrap();

            assert!(!state.start_poll());
            assert!(!state.notify_by_ref());
        });
    }
}
