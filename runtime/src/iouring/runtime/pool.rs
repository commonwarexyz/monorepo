//! Pool workers' threads, ordinary-task polling, stealing, and shutdown
//! cleanup.
//!
//! Each runner polls ordinary tasks on a pool of workers: worker zero on the
//! thread calling [`crate::Runner::start`], and each other worker on a thread
//! named `iou-pool-{index}`, which [`Threads`] starts and joins.
//!
//! This module holds the runtime layer of pool workers: their OS threads, the
//! polling of ordinary tasks and the steal before parking on [`Worker`], and a
//! pool worker's shutdown cleanup ([`Worker::cleanup_pool`]). The scheduling
//! structure that every task and thread reaches ([`Pool`], run queues, global
//! queue, idle state, timers, and the shutdown barrier state) lives in
//! [`sched::pool`].
//!
//! [`sched::pool`]: crate::iouring::sched::pool

use super::{BATCH_SIZE, Resident, Shared, Worker};
use crate::{
    iouring::{
        engine::park::Parker,
        panics::{Panic, Panics},
        sched::{
            idle::Searcher,
            local::Local,
            pool::{Pick, Pool, Shift},
            task::{AfterPoll, Runnable},
        },
    },
    utils::Panicker,
};
use std::{
    cell::RefCell,
    mem,
    num::NonZeroU64,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Polling time after which a pool worker whose latest service pass left work
/// behind ends its batch of task polls.
///
/// A service pass gives request deadlines and the worker's sleeps separate
/// expiry budgets of [`BUDGET`] each. A pool worker limits its own sleep fires
/// to its run queue's room, clamped to at least one and at most one budget.
/// This lets expiry progress even if the queue stays full, while limiting
/// bursts that could overflow the queue and export a recently requeued task to
/// the global queue. Wakes from completed requests or from rescuing a peer can
/// add to the burst.
///
/// Later sleeps can spend the budget on refiles without waking anything.
/// Remaining due sleeps wait for another pass and fire in the wheel's order
/// (see [`timers`]). When the expiry sample reaches their deadlines, a task
/// multiplexing sleeps can complete them on repoll before their registrations
/// fire. Request deadlines and rescue of a peer's sleeps use their full expiry
/// budgets without a separate fire cap.
///
/// Between two passes the worker polls a batch of up to [`BATCH_SIZE`] tasks,
/// so with long polls a full batch would hold each further budget back by that
/// many polls. While the latest pass left work behind (see
/// [`Worker::backlog`]), the worker also checks the time after each poll and
/// ends the batch once this slice has passed and its run queue has room, so the
/// next pass follows after about one slice and one poll, plus the root poll and
/// callbacks of the turn. A pass into a full run queue could fire only one
/// sleep, whose wake would overflow the queue. A budget's pass is short next to
/// the slice, so tasks keep most of the worker while a backlog drains. A batch
/// still ends earlier at [`BATCH_SIZE`] polls or an empty queue.
///
/// [`BUDGET`]: crate::iouring::wheel::BUDGET
/// [`timers`]: crate::iouring::sched::timers
pub(super) const BACKLOG_SLICE: Duration = Duration::from_micros(50);

/// The threads of the pool workers after worker zero, which runs on the
/// runner's thread.
///
/// Worker zero must finish its cleanup before these threads are joined or this
/// value is dropped, so the other workers can pass the shutdown barrier.
#[derive(Default)]
pub(super) struct Threads {
    /// Join handles in worker order, starting at worker one, each joined once
    /// its worker has cleaned up.
    handles: Vec<JoinHandle<()>>,
}

impl Threads {
    /// Start pool worker `index` with `parker`, the parker [`Pool::new`]
    /// returned for it, and wait until it has created its io_uring ring. Every
    /// failure of a started worker is sent to `failures` (see
    /// [`super::fail_runner`]), which interrupts the root while it runs. The
    /// runner collects a later one after joining the pool.
    ///
    /// Worker zero starts every other worker this way, in index order, after
    /// it enters the shutdown barrier. Panics with a startup failure, after
    /// which worker zero's cleanup stops the workers already started.
    pub(super) fn start(
        &mut self,
        shared: &Arc<Shared>,
        failures: &Panicker,
        index: usize,
        parker: Parker,
    ) {
        #[cfg(test)]
        let _fault = super::tests::before_pool_worker(shared, index);
        let handle = Resident::Pool(index as u32).start(shared, failures, parker);
        self.handles.push(handle);
    }

    /// Join every worker, resuming the first panic returned by a join. A later
    /// payload is leaked rather than dropped, since its destructor may panic.
    pub(super) fn join(&mut self) {
        let mut first: Option<Panic> = None;
        for thread in self.handles.drain(..) {
            if let Err(panic) = thread.join() {
                if first.is_none() {
                    first = Some(panic);
                } else {
                    mem::forget(panic);
                }
            }
        }

        if let Some(panic) = first {
            resume_unwind(panic);
        }
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        // Joins the workers when an unwind skips the runner's own join. Worker
        // zero's cleanup, which runs first, has stopped them.
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| self.join())) {
            mem::forget(panic);
        }
    }
}

impl Worker {
    /// Poll a bounded batch of ordinary tasks from this pool worker's run queue
    /// and the pool's global queue.
    ///
    /// Bounds task polling so a self-waking task cannot starve the root,
    /// mailbox, or io_uring service. While the latest service pass left work
    /// behind (see [`Worker::backlog`]), a slice of [`BACKLOG_SLICE`] ends the
    /// batch once the run queue has room, so budgeted passes keep pace however
    /// long each poll runs.
    #[inline]
    pub(super) fn poll_pool(
        &self,
        pool: &Pool,
        searcher: &mut Searcher<'_>,
        shift: &mut Shift<'_>,
        owner: NonZeroU64,
    ) {
        let slice_end = self.backlog.then(|| Instant::now() + BACKLOG_SLICE);

        for _ in 0..BATCH_SIZE {
            let Some(runnable) = self.next_runnable(shift) else {
                break;
            };

            // User code can wake a backlog and wait for a peer to run it.
            // Return the count so those wakes can kick a parked peer.
            searcher.leave_search();

            // The inner wrapper handles user polling policy. The poll also
            // contains the destruction of a finished or cancelled future.
            match runnable.poll(owner) {
                AfterPoll::Done => {}

                // Offer the runnable woken during its poll at the tail
                // of this worker's run queue. A full queue or a thief's
                // claim can send it to the global queue.
                AfterPoll::Requeue(runnable) => {
                    pool.enqueue(self.local.borrow_mut().ready_mut(), runnable);
                }

                // The future is gone, so releasing the set's reference and
                // the runnable's runs no user code.
                AfterPoll::Retire(task) => drop(self.shared.tasks.remove(&task)),
            }

            // A pass could only overflow a full run queue, so the
            // slice ends the batch once the queue has room.
            if slice_end.is_some_and(|end| Instant::now() >= end)
                && self.local.borrow().ready().room() > 0
            {
                break;
            }
        }
    }

    /// Take the next runnable to poll, as `shift` picks it: a share of the
    /// pool's global queue every [`super::Config::with_global_queue_interval`]
    /// calls, otherwise the oldest runnable in this worker's run queue,
    /// otherwise a share of the global queue. An empty global take falls back
    /// to the run queue. `shift` must be this pool worker's, and the caller
    /// must hold no Local borrow.
    // The drive loop is instantiated in the caller's crate, so the common case
    // is inlined there and the global queue sits behind a call.
    #[inline]
    #[must_use]
    fn next_runnable(&self, shift: &mut Shift<'_>) -> Option<Runnable> {
        match shift.step(|| self.local.borrow_mut().ready_mut().pop()) {
            Pick::Ready(runnable) => Some(runnable),
            Pick::Empty => None,
            Pick::Global => Self::take_global(&self.local, shift),
        }
    }

    /// Take a share of the global queue through `shift`, falling back to the
    /// run queue, with Local borrowed only inside. `local` must be an
    /// unborrowed pool worker of `shift`'s pool.
    #[inline(never)]
    #[must_use]
    fn take_global(local: &RefCell<Local>, shift: &Shift<'_>) -> Option<Runnable> {
        shift.take_global(local.borrow_mut().ready_mut())
    }

    /// Try to steal from the other run queues, then publish this worker idle
    /// and look once more. Returns whether to run again instead of waiting,
    /// because the search stole or observed work or a claim answered the last
    /// look, even if that work is gone by the next turn. `searcher` must be
    /// this worker's, with its run queue empty and Local unborrowed. A true
    /// result leaves no publication but may hold a search count. A false result
    /// leaves a live publication for the caller to end through
    /// [`Searcher::finish_park`] once its wait or spin returns.
    pub(super) fn search_before_park(&self, searcher: &mut Searcher<'_>) -> bool {
        if searcher.search(self.local.borrow_mut().ready_mut()) {
            return true;
        }

        #[cfg(test)]
        super::tests::at_park(super::tests::ParkPoint::BeforeIdle);

        if searcher.publish_and_look(self.local.borrow_mut().ready_mut()) {
            return true;
        }

        #[cfg(test)]
        super::tests::at_park(super::tests::ParkPoint::BeforeWait);

        false
    }

    /// Wait for the pool to close, stop the peer pool workers on worker zero,
    /// discard this worker's run queue, drain the task set, wait at the pool's
    /// shutdown barrier, and close this worker's mailbox.
    pub(super) fn cleanup_pool(&mut self, index: u32) {
        // A pool worker that stopped early, after a failure, waits for the
        // runner to close the pool, so the set it drains below is closed and
        // retains the task of every runnable it discards. The drive loop
        // withdrew this worker from the idle set and returned its search count
        // when it ended, unwinding included, so no wake is spent on it and no
        // kick waits for it here.
        let shared = self.shared.clone();
        shared.pool.wait_closed();

        // On the runner's normal path, worker zero gets here after the
        // supervision tree is aborted, so the workers it stops destroy only
        // cancelled tasks and the runner's metrics task. Stopping them in
        // cleanup also releases the barrier below when an unwind skips the
        // runner's shutdown.
        if index == 0 {
            shared.pool.stop();
        }

        // Each task is retained for teardown or already cleared, so
        // discarding its runnable runs no user code under this borrow. A
        // thief can retain runnables it took until it reaches the barrier
        // below.
        self.local.borrow_mut().ready_mut().discard();

        // Destroy futures before closing I/O so their observers can detach.
        // Clear outside local borrows and set locks. A task still polling
        // on another worker leaves destruction to that poller.
        for task in shared.tasks.drain(index as usize) {
            Panics::contain(|| task.clear());
        }

        // A task polled on one worker can hold registrations on another,
        // whose mailbox forwards their results and whose timers its sleeps
        // poll. No pool worker closes its mailbox or its timers, or drops
        // the forwards it took from its mailbox, until every pool worker
        // has drained the set and finished its last poll, so no poll finds
        // a registration's worker closed. An empty set is no such barrier,
        // since another worker may still be dropping a future.
        shared.pool.finish();

        // No pool task can run from here on, so the mailbox can close.
        let mailbox = self.local.borrow().mailbox().clone();
        self.close_mailbox(&mailbox);
    }
}
