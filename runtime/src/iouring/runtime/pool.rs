//! Pool workers' threads, ordinary-task polling, stealing, and shutdown
//! cleanup.
//!
//! Each runner polls ordinary tasks on a pool of workers: worker zero on the
//! thread calling [`crate::Runner::start`], and each other worker on a thread
//! named `iou-pool-{index}`, which [`Threads`] starts and joins.
//!
//! This module holds the runtime layer of pool workers: their OS threads, the
//! polling of ordinary tasks and the steal before parking on [`Worker`], the
//! size and limit of a worker's batches of polls ([`Batches`]), and a pool
//! worker's shutdown cleanup ([`Worker::cleanup_pool`]). The scheduling
//! structure that every task and thread reaches ([`Pool`], run queues, global
//! queue, idle state, timers, and the shutdown barrier state) lives in
//! [`sched::pool`].
//!
//! [`sched::pool`]: crate::iouring::sched::pool

use super::{BATCH_SIZE, Resident, Shared, Worker};
use crate::{
    iouring::{
        engine::park::Parker,
        panics::Panics,
        sched::{
            idle::Searcher,
            local::Local,
            pool::{Pick, Pool, Shift},
            task::{AfterPoll, Runnable},
        },
        wheel::InstantExt as _,
    },
    utils::Panicker,
};
use std::{
    cell::RefCell,
    num::NonZeroU64,
    sync::Arc,
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Time a pool worker aims to spend between two service passes, so its timers
/// and I/O completions, served by those passes, wait about as long behind long
/// polls as behind short ones.
///
/// A batch that its limit ends, its paced size or the deadline cap below, is
/// timed from the service pass before it to the pass after it, by the time
/// samples those passes take anyway, so it reads no clock of its own. The time
/// per poll it gives therefore includes the turn's service pass, root poll,
/// messages and callbacks. The size is set so that the next turn lasts about
/// this long, and stays between one poll and [`BATCH_SIZE`]: any timed batch
/// can shrink it at once, and only one that polled its full size can grow it,
/// at most twofold. Polls short enough to fill a batch within this time keep
/// [`BATCH_SIZE`]. The size cannot tell the turn's other work from its polls,
/// so while a turn's service pass or callbacks alone take about this long or
/// more, the batch shrinks to a few polls, and to one once they take twice as
/// long, which keeps the passes as close as that work allows. A batch that
/// ends before its limit because the run queue emptied or the backlog slice
/// ran out is not timed and changes nothing, while one whose last poll also
/// used up the slice is timed. Nor is the first batch after an idle wait,
/// which follows no pass: the wait leaves the time unread until the next pass,
/// as it does for sleeps.
///
/// Only a service pass fires a sleep, so a batch also ends about when the
/// worker's earliest sleep or request deadline comes due: its polls are capped
/// at those that fit between the latest pass and that deadline, at the time per
/// poll of the latest timed batch, capped or not, so a worker whose every batch
/// the cap ends still follows its polls' length. Without the cap a sleep that
/// comes due just after a pass waits a whole batch, and a task that sleeps
/// again right after each wake, for a period that is a multiple of the turn's
/// length, comes due just after a pass every time. The cap reads no clock. It
/// takes the cached deadline bounds at the batch's start, which can be early,
/// costing an extra pass, and do not see a sleep or request registered during
/// the batch. It stays off until a batch has been timed, and for the first
/// batch after an idle wait.
///
/// A batch that reaches its limit with a full run queue goes on until the queue
/// has room, or until it has made [`BATCH_SIZE`] polls. A pass into a full
/// queue still fires one due sleep, and that wake, like one from a completed
/// request, would overflow the queue and move its newest half, with a task that
/// has just requeued itself, to the back of the global queue. With a limit of
/// one, a single task that requeues itself could fill the queue again before
/// every pass. A poll that does not requeue its task leaves room, so such a
/// batch usually ends within a few polls. While every task requeues itself, no
/// poll leaves room, and a pass still follows every [`BATCH_SIZE`] polls.
pub(super) const BATCH_TIME: Duration = Duration::from_micros(500);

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
/// Between two passes the worker polls a batch paced to about [`BATCH_TIME`],
/// so with long polls a batch would hold each further budget back by several
/// of them. While the latest pass left work behind (see
/// [`Worker::backlog`]), the worker also checks the time after each poll and
/// ends the batch once this slice has passed and its run queue has room, so the
/// next pass follows after about one slice and one poll, plus the root poll and
/// callbacks of the turn. A pass into a full run queue could fire only one
/// sleep, whose wake would overflow the queue. A budget's pass is short next to
/// the slice, so tasks keep most of the worker while a backlog drains. A batch
/// still ends earlier at its paced size or at the deadline cap, under the same
/// condition on room, or at an empty queue.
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

    /// Join every worker thread. Each resident worker catches all failures
    /// inside [`Resident::run`] and publishes them through the runner's
    /// worker-failure channel, so no join fails. Should one fail anyway, every
    /// other thread is still joined before this panics, so none is detached.
    pub(super) fn join(&mut self) {
        let mut failed = false;
        for thread in self.handles.drain(..) {
            failed |= thread.join().is_err();
        }

        assert!(!failed, "resident pool worker catches all failures");
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        // Joins the workers when an unwind skips the runner's own join. Worker
        // zero's cleanup, which runs first, has stopped them.
        self.join();
    }
}

/// The size and limit of a pool worker's batches of task polls, paced so that
/// a turn lasts about [`BATCH_TIME`] and capped at the worker's next deadline.
pub(super) struct Batches {
    /// Task polls in the next batch unless a deadline caps it.
    size: usize,
    /// When the latest service pass sampled the time, unless the worker waited
    /// idle since, which would make the next batch read as long.
    last_pass: Option<Instant>,
    /// The polls of a batch that reached its limit since the latest pass, and
    /// whether that limit was the paced size, for the next pass to time.
    ended: Option<(usize, bool)>,
    /// The polls of the latest timed batch and the nanoseconds from the pass
    /// before it to the pass after it, which give the time per poll that caps
    /// a batch at the worker's next deadline. No polls before the first.
    timed: (u64, u64),
}

impl Batches {
    /// Full batches, until the first is timed.
    pub(super) const fn new() -> Self {
        Self {
            size: BATCH_SIZE,
            last_pass: None,
            ended: None,
            timed: (0, 0),
        }
    }

    /// Polls the next batch may make: its paced size, capped so that the batch
    /// ends about when the earliest sleep or request deadline after the latest
    /// pass, from `next_deadline`, comes due, at the time per poll of the
    /// latest timed batch. Without a timed batch or after an idle wait, it is
    /// the paced size and `next_deadline` is not called. At least one.
    #[inline]
    fn limit(&self, next_deadline: impl FnOnce() -> Option<Instant>) -> usize {
        let Some(start) = self.last_pass else {
            return self.size;
        };
        let (polls, elapsed) = self.timed;
        if polls == 0 {
            return self.size;
        }

        // The deadline caps the batch when fewer than its paced size of polls,
        // each taking elapsed / polls, fit before it, which needs a division
        // only then. A cap that ends the batch just before the deadline leaves
        // the next batch one poll, after which a pass fires it.
        match next_deadline() {
            Some(deadline) if deadline > start => {
                let fit = deadline.nanos_since(start).saturating_mul(polls);
                if fit < (self.size as u64).saturating_mul(elapsed) {
                    fit.div_ceil(elapsed) as usize
                } else {
                    self.size
                }
            }
            _ => self.size,
        }
    }

    /// Record a batch that made `polled` polls against its `limit`, which it
    /// exceeds if the run queue was full there. Only a batch that reached its
    /// limit is timed: one that ended sooner because the run queue emptied or
    /// the backlog slice ran out is not.
    #[inline]
    const fn end(&mut self, polled: usize, limit: usize) {
        if polled >= limit {
            self.ended = Some((polled, limit == self.size));
        }
    }

    /// Record a service pass that sampled `now`, and time the batch before it
    /// from the pass before that, if it reached its limit.
    #[inline]
    pub(super) fn pass(&mut self, now: Instant) {
        if let Some((polled, full)) = self.ended.take()
            && let Some(start) = self.last_pass
        {
            self.pace(polled, full, now.nanos_since(start).max(1));
        }
        self.last_pass = Some(now);
    }

    /// Forget the latest pass after an idle wait, so the next batch is neither
    /// timed nor capped.
    #[inline]
    pub(super) const fn rest(&mut self) {
        self.last_pass = None;
    }

    /// Take the time per poll from a batch of `polled` polls that took
    /// `elapsed` nanoseconds from pass to pass, and size the next batch so that
    /// a turn lasts about [`BATCH_TIME`]. Any timed batch can shrink the size,
    /// and only one whose limit was the paced size, `full`, can grow it.
    #[inline(never)]
    fn pace(&mut self, polled: usize, full: bool, elapsed: u64) {
        let polls = polled as u64;
        self.timed = (polls, elapsed);

        // The size changes if the paced size would take longer than the target
        // at this time per poll, or if a full batch below the maximum may grow.
        // Otherwise it stays, without a division.
        let target = BATCH_TIME.as_nanos() as u64;
        let size = self.size as u64;
        if size.saturating_mul(elapsed) > polls * target || (full && size < BATCH_SIZE as u64) {
            // Shrink at once after any timed batch, so a worker whose batches
            // a deadline caps still follows polls that turn long. Grow the size
            // at most twofold, however many polls the batch made past it, and
            // after a full batch only, so a few short polls do not send a
            // worker of long polls back to a full batch.
            let next = ((polls * target + elapsed / 2) / elapsed).clamp(1, BATCH_SIZE as u64);
            self.size = if full {
                next.min(2 * size)
            } else {
                next.min(size)
            } as usize;
        }
    }
}

impl Worker {
    /// Poll a bounded batch of ordinary tasks from this pool worker's run queue
    /// and the pool's global queue, up to the limit [`Batches`] sets.
    ///
    /// Bounds task polling so a self-waking task cannot starve the root,
    /// mailbox, or io_uring service. While the latest service pass left work
    /// behind (see [`Worker::backlog`]), a slice of [`BACKLOG_SLICE`] ends the
    /// batch as its limit does, so budgeted passes keep pace however long each
    /// poll runs. Either ends it only once the run queue has room, and
    /// [`BATCH_SIZE`] polls end it regardless.
    #[inline]
    pub(super) fn poll_pool(
        &mut self,
        pool: &Pool,
        searcher: &mut Searcher<'_>,
        shift: &mut Shift<'_>,
        owner: NonZeroU64,
    ) {
        let slice_end = self.backlog.then(|| Instant::now() + BACKLOG_SLICE);

        let limit = self.batches.limit(|| self.local.borrow().next_deadline());
        let mut polled = 0;
        while polled < BATCH_SIZE {
            let Some(runnable) = self.next_runnable(shift) else {
                break;
            };
            polled += 1;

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

            // A pass could only overflow a full run queue, so the limit and the
            // slice end the batch once the queue has room.
            if (polled >= limit || slice_end.is_some_and(|end| Instant::now() >= end))
                && self.local.borrow().ready().room() > 0
            {
                break;
            }
        }

        // The next pass times a batch that reached its limit, including one
        // whose last poll also used up the backlog slice.
        self.batches.end(polled, limit);
    }

    /// Take the next runnable to poll, as `shift` picks it: a share of the
    /// pool's global queue on a forced pick, at most
    /// [`super::Config::with_global_queue_interval`] calls apart (see
    /// [`Shift`]), otherwise the oldest runnable in this worker's run queue,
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

#[cfg(test)]
mod tests {
    use super::{BACKLOG_SLICE, BATCH_TIME, Batches};
    use crate::{
        IoBufMut, Runner as _,
        iouring::{
            engine::{
                driver::{MAX_FLUSHES, tests::in_flight},
                park::tests::notifications,
                request::{RecvRequest, Request, RequestOutput},
            },
            operation::Operation,
            runtime::{tests::*, *},
            sched::{
                idle::tests::{WakePoint, on_wake_point},
                pool::{MIN_SPAN, tests::on_next_overflow},
                queue::CAPACITY,
                task::tests::{AFTER_INSERT, cancelled},
                timers,
            },
            wheel::BUDGET,
        },
        utils::{extract_panic_message, reschedule},
    };
    use commonware_utils::channel::oneshot;
    use futures::{
        FutureExt,
        executor::block_on,
        future::pending,
        task::{ArcWake, waker},
    };
    use std::{
        cell::Cell,
        collections::{HashMap, HashSet},
        io::Write as _,
        os::{fd::OwnedFd, unix::net::UnixStream},
        sync::{Barrier, OnceLock, atomic::AtomicUsize},
        task::Wake,
        thread::ThreadId,
    };

    /// Worker one is still polling. Wait for worker zero to finish draining, or
    /// for its timers to close early, so the poll observes that failure.
    fn wait_for_drain(pool: &Pool, task: &Task) {
        spin_until(
            || pool.active() == 1 || pool.timers()[0].is_closed(),
            "worker zero must reach the shutdown barrier",
        );

        assert!(cancelled(task), "teardown must clear the task");
    }

    /// Spawn `left` tasks one at a time from threads outside the pool, each
    /// while its predecessor polls, so each waits in the global queue alone.
    /// Each records `polls` when it starts, and the last sends the records
    /// through `done`.
    fn chain_foreign_spawns(
        context: Context,
        polls: Arc<AtomicUsize>,
        mut records: Vec<usize>,
        left: usize,
        done: oneshot::Sender<Vec<usize>>,
    ) {
        thread::spawn(move || {
            let next = context.child("chain");
            context.child("foreign").spawn(move |_| async move {
                records.push(polls.load(Ordering::Relaxed));
                if left == 1 {
                    let _ = done.send(records);
                } else {
                    chain_foreign_spawns(next, polls, records, left - 1, done);
                }
            });
        })
        .join()
        .unwrap();
    }

    /// Run a chain of `count` foreign spawns of the pool's tasks, each
    /// requested by its predecessor's poll, and return the polls counted at
    /// each task's poll, oldest first. A helper thread spins for each request
    /// and spawns the next task, so a poll of the chain lasts about as long as
    /// a short poll, not as long as starting a thread, and never waits for the
    /// helper. Each task lands in the global queue after its predecessor's
    /// poll, so it waits at least until the next forced look of a worker whose
    /// run queue stays busy.
    async fn chain_quick_foreign_spawns(
        context: Context,
        polls: Arc<AtomicUsize>,
        count: usize,
    ) -> Vec<usize> {
        let records = Arc::new(Mutex::new(Vec::new()));
        let requested = Arc::new(AtomicUsize::new(1));
        let (done, finished) = oneshot::channel();
        let helper = thread::spawn({
            let records = records.clone();
            move || {
                let mut done = Some(done);
                for link in 0..count {
                    spin_until(
                        || requested.load(Ordering::Acquire) > link,
                        "the chain must request its next task",
                    );
                    let (records, polls, asked) =
                        (records.clone(), polls.clone(), requested.clone());
                    let done = if link + 1 == count { done.take() } else { None };
                    context.child("foreign").spawn(move |_| async move {
                        records.lock().push(polls.load(Ordering::Relaxed));
                        match done {
                            Some(done) => drop(done.send(())),
                            None => drop(asked.fetch_add(1, Ordering::Release)),
                        }
                    });
                }
            }
        });
        finished.await.unwrap();
        helper.join().unwrap();
        records.lock().clone()
    }

    /// Wakes a stored task waker, then panics. The wake queues the task on the
    /// current worker, so the failing worker still holds the task's runnable.
    struct WakeThenPanic(Mutex<Option<Waker>>);

    impl ArcWake for WakeThenPanic {
        fn wake_by_ref(this: &Arc<Self>) {
            if let Some(waker) = this.0.lock().take() {
                waker.wake();
            }

            panic!("injected pool worker callback failure");
        }
    }

    /// Records the thread that wakes it, queues a deferred drop of
    /// [`PanicOnDrop`], and panics.
    struct CleanupFailure(Mutex<Option<mpsc::Sender<ThreadId>>>);

    impl ArcWake for CleanupFailure {
        fn wake_by_ref(this: &Arc<Self>) {
            if let Some(failed_on) = this.0.lock().take() {
                let _ = failed_on.send(thread::current().id());
            }

            Local::current()
                .unwrap()
                .borrow_mut()
                .defer_drop(waker(Arc::new(PanicOnDrop)));

            panic!("injected worker failure");
        }
    }

    /// A task that requeues itself after spinning for a fixed duration on each
    /// poll, counting its completed polls.
    struct LongPoller<T: Send + 'static = ()> {
        /// Polls completed so far.
        polls: Arc<AtomicUsize>,
        /// Signal telling the task to exit on its next poll.
        stop: Arc<AtomicBool>,
        /// Handle to the spawned task.
        task: Handle<T>,
    }

    impl LongPoller<()> {
        /// Spawn a poller on `context` whose every poll spins for `work` until
        /// [`Self::stop`] is called.
        fn spawn(context: &Context, work: Duration) -> Self {
            Self::spawn_until(context, work, (), |()| false)
        }
    }

    impl<T: Send + 'static> LongPoller<T> {
        /// Spawn a poller on `context` whose every poll spins for `work`,
        /// counts the poll, and runs `on_poll` on `state`, stopping once
        /// [`Self::stop`] is called or `on_poll` returns `true`.
        fn spawn_until(
            context: &Context,
            work: Duration,
            mut state: T,
            mut on_poll: impl FnMut(&mut T) -> bool + Send + 'static,
        ) -> Self {
            let polls = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let task = context.child("spinner").spawn({
                let polls = polls.clone();
                let stop = stop.clone();
                move |_| async move {
                    while !stop.load(Ordering::Relaxed) {
                        let began = Instant::now();
                        while began.elapsed() < work {
                            std::hint::spin_loop();
                        }

                        polls.fetch_add(1, Ordering::Relaxed);
                        if on_poll(&mut state) {
                            break;
                        }

                        reschedule().await;
                    }

                    state
                }
            });

            Self { polls, stop, task }
        }

        /// Clone of the poll counter for tasks that sample it directly.
        fn counter(&self) -> Arc<AtomicUsize> {
            self.polls.clone()
        }

        /// Tell the poller to finish and await its final state.
        async fn stop(self) -> T {
            self.stop.store(true, Ordering::Relaxed);
            self.task.await.unwrap()
        }

        /// Await a poller whose `on_poll` callback stops it on its own.
        async fn finish(self) -> T {
            self.task.await.unwrap()
        }
    }

    /// Counts a task's polls that share one service time, so no service pass
    /// came between them.
    #[derive(Default)]
    struct Runs {
        /// Service time of the latest poll.
        turn: Option<Instant>,
        /// Polls that shared it so far.
        run: usize,
    }

    impl Runs {
        /// Count a poll, returning its service time and how many polls have
        /// shared that so far.
        fn count(&mut self) -> (Option<Instant>, usize) {
            let turn = timers::tests::turn();
            self.run = if turn == self.turn { self.run + 1 } else { 1 };
            self.turn = turn;
            (turn, self.run)
        }
    }

    /// Spawn a poller whose every poll spins for twice the backlog slice, and
    /// whose final state ends with the longest run of its polls between two
    /// service passes while `draining` was set.
    fn spin_while_draining(
        context: &Context,
        draining: Arc<AtomicBool>,
    ) -> LongPoller<(Runs, usize)> {
        LongPoller::spawn_until(
            context,
            2 * BACKLOG_SLICE,
            (Runs::default(), 0),
            move |(runs, longest)| {
                let (_, run) = runs.count();
                if draining.load(Ordering::Relaxed) {
                    *longest = run.max(*longest);
                }

                false
            },
        )
    }

    /// Run a batch on `batches` that makes `polled` polls, or its limit if that
    /// is fewer, with `deadline` as the worker's next deadline, followed by a
    /// pass `took` after the latest one, at `at`.
    fn run_batch(
        batches: &mut Batches,
        at: &mut Instant,
        polled: usize,
        took: Duration,
        deadline: Option<Instant>,
    ) {
        let limit = batches.limit(|| deadline);
        batches.end(polled.min(limit), limit);
        *at += took;
        batches.pass(*at);
    }

    /// Shutdown disposes of a task that was never polled, whose future panics
    /// on drop, without the panic escaping the runner, whether task panics are
    /// caught or not. The future drops once and the handle reports
    /// [`Error::Closed`].
    #[rstest::rstest]
    #[case::local(false)]
    #[case::foreign(true)]
    fn test_unpolled_task_disposal_is_contained(#[case] foreign: bool) {
        for catch in [false, true] {
            let drops = Arc::new(AtomicUsize::new(0));
            let guard = PanickingDrop(drops.clone());
            let polled = Arc::new(AtomicBool::new(false));
            let task_polled = polled.clone();

            // Retain the handle to check its result after the pool closes.
            #[allow(clippy::async_yields_async)]
            let handle =
                Runner::new(config().with_catch_panics(catch)).start(|context| async move {
                    let child = context.child("unpolled");
                    let spawn = move || {
                        child.spawn(move |_| async move {
                            let _guard = guard;
                            task_polled.store(true, Ordering::SeqCst);
                            pending::<()>().await;
                        })
                    };

                    // Spawn either into worker zero's run queue or from a
                    // foreign thread into the global queue, then return before
                    // polling it.
                    if foreign {
                        thread::spawn(spawn).join().unwrap()
                    } else {
                        spawn()
                    }
                });

            // The task never polled, and its destructor ran once despite its
            // panic.
            assert!(matches!(block_on(handle), Err(Error::Closed)));
            assert!(!polled.load(Ordering::SeqCst));
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }
    }

    /// A task that wakes itself during its poll runs again only after the work
    /// already queued, and completed tasks leave the task set.
    #[test]
    fn test_self_woken_task_requeues_behind_queued_work() {
        let order = Runner::new(config()).start(|context| async move {
            // Each task records its polls. The first wakes itself once, while
            // the second waits behind it in the run queue.
            let order = Arc::new(Mutex::new(Vec::new()));
            let first = context.child("first").spawn({
                let order = order.clone();
                move |_| async move {
                    order.lock().push("first");
                    reschedule().await;
                    order.lock().push("first again");
                }
            });

            let second = context.child("second").spawn({
                let order = order.clone();
                move |_| async move { order.lock().push("second") }
            });

            first.await.unwrap();
            second.await.unwrap();

            // Only the runner's service task is still registered.
            assert_eq!(context.shared.tasks.live(), 1);
            order.lock().clone()
        });

        // The self-woken task ran again only after the queued one.
        assert_eq!(order, ["first", "second", "first again"]);
    }

    /// Shutdown between a foreign registration and delivery of its first
    /// runnable clears the task without polling it.
    #[test]
    fn test_shutdown_between_registration_and_first_runnable_clears_the_task() {
        // The payload counts the future's drop, and the future records whether
        // it was polled. The channel releases the paused registration.
        let drops = Arc::new(AtomicUsize::new(0));
        let polled = Arc::new(AtomicBool::new(false));
        let payload = DropCount(drops.clone());
        let future_polled = polled.clone();
        let (release, released) = mpsc::channel::<()>();

        let publisher = Runner::new(config()).start(|context| async move {
            let (inserted, inserting) = oneshot::channel();
            let publisher = thread::spawn(move || {
                // Pause this thread's registration once the set holds the task,
                // before its first runnable reaches the pool.
                AFTER_INSERT.set(Some(Box::new(move || {
                    inserted.send(()).unwrap();
                    released.recv_timeout(TEST_TIMEOUT).unwrap();
                })));

                context.child("foreign").spawn(move |_| async move {
                    let _payload = payload;
                    future_polled.store(true, Ordering::Relaxed);
                })
            });

            // Shut down while the publisher holds the only runnable.
            inserting.await.unwrap();
            publisher
        });

        // Teardown drained the set and dropped the future without polling it.
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(!polled.load(Ordering::Relaxed));

        // The pool's global queue has closed, so delivery discards the
        // runnable, and the handle is already closed.
        release.send(()).unwrap();
        let handle = publisher.join().unwrap();
        assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(!polled.load(Ordering::Relaxed));
    }

    /// Teardown drops every idle or queued future, spawned locally or from
    /// another thread, while the worker's timers are still registered.
    #[test]
    fn test_teardown_drops_every_future_before_closing_timers() {
        /// Record whether the worker still holds timers when a future is
        /// dropped.
        struct TimerCheck {
            /// Futures dropped.
            drops: Arc<AtomicUsize>,
            /// Futures dropped while the worker's timers were still open.
            early: Arc<AtomicUsize>,
        }

        impl Drop for TimerCheck {
            fn drop(&mut self) {
                // The future's own sleep drops after this guard, so its timer
                // is still registered unless teardown has already closed its
                // timers.
                let local = Local::current().expect("future dropped off its worker");

                if !local.borrow().timers().shared().is_closed() {
                    self.early.fetch_add(1, Ordering::Relaxed);
                }

                self.drops.fetch_add(1, Ordering::Relaxed);
            }
        }

        /// Tasks spawned, half of them from another thread.
        const TASKS: usize = 32;

        // Each task polls an hour-long sleep to pending before it reports
        // ready, so its timer is registered when teardown drops it.
        let drops = Arc::new(AtomicUsize::new(0));
        let early = Arc::new(AtomicUsize::new(0));
        let idle = Runner::new(config()).start(|context| {
            let (drops, early) = (drops.clone(), early.clone());
            async move {
                let mut started = Vec::new();
                let mut wakes = Vec::new();
                for index in 0..TASKS {
                    let (ready, ready_receiver) = oneshot::channel();
                    let (wake, woken) = oneshot::channel::<()>();
                    let guard = TimerCheck {
                        drops: drops.clone(),
                        early: early.clone(),
                    };

                    let spawner = context.child("pending");
                    let spawn = move || {
                        spawner.spawn(move |context| async move {
                            let mut sleep = Box::pin(context.sleep(Duration::from_secs(3600)));
                            assert!(futures::poll!(&mut sleep).is_pending());
                            let _guard = guard;
                            ready.send(()).unwrap();
                            let _ = woken.await;
                            sleep.await;
                        })
                    };

                    // Half the tasks are spawned from another thread.
                    if index % 2 == 0 {
                        spawn();
                    } else {
                        thread::spawn(spawn).join().unwrap();
                    }

                    started.push(ready_receiver);
                    wakes.push(wake);
                }

                for ready in started {
                    ready.await.unwrap();
                }

                // Wake half the tasks, whose runnables stay queued since the
                // root returns without yielding. The rest stay idle, since
                // their senders outlive the runner.
                let (woken, idle): (Vec<_>, Vec<_>) = wakes
                    .into_iter()
                    .enumerate()
                    .partition(|(index, _)| index % 4 < 2);

                for (_, wake) in woken {
                    wake.send(()).unwrap();
                }

                idle
            }
        });

        // Every future dropped, each while its worker's timers were open.
        assert_eq!(drops.load(Ordering::Relaxed), TASKS);
        assert_eq!(early.load(Ordering::Relaxed), TASKS);

        // The idle tasks' wake senders outlived the runner.
        drop(idle);
    }

    /// Tasks spread across the workers and complete.
    ///
    /// With one worker every task runs on the root's thread. With more, the
    /// root's second spawn takes its first back and pushes both into the global
    /// queue, and its later spawns go there too, so other workers take every
    /// task while the root holds worker zero.
    #[test]
    fn test_tasks_spread_across_workers_and_complete() {
        for count in [1, 2, 4] {
            // The root borrows state of the runner's thread, which it may since
            // it runs there.
            let borrowed = Rc::new(Cell::new(0));
            let state = &borrowed;
            let cfg = config().with_worker_threads(NZUsize!(count));
            assert_eq!(cfg.worker_threads().get(), count);
            Runner::new(cfg).start(|context| async move {
                let root = thread::current().id();
                let started = Arc::new(AtomicUsize::new(0));
                let mut tasks = Vec::new();
                for _ in 0..count * 3 {
                    let started = started.clone();
                    tasks.push(context.child("worker").spawn(move |_| async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        thread::current().id()
                    }));
                }

                // Other workers take every task from the global queue while the
                // root holds worker zero.
                if count > 1 {
                    let deadline = Instant::now() + TEST_TIMEOUT;
                    while started.load(Ordering::SeqCst) < count * 3 {
                        assert!(
                            Instant::now() < deadline,
                            "globally queued tasks must start"
                        );
                        std::hint::spin_loop();
                    }
                }

                let mut ids = Vec::new();
                for task in tasks {
                    ids.push(task.await.unwrap());
                }

                // No more threads than workers ran the tasks. With one worker
                // every task ran on the root's thread. With more, none did.
                let distinct = ids.iter().collect::<HashSet<_>>();
                assert!(distinct.len() <= count);
                if count == 1 {
                    assert!(ids.iter().all(|id| *id == root));
                } else {
                    assert!(ids.iter().all(|id| *id != root), "tasks must spread");
                }

                state.set(1);
            });

            // The root ran to completion, and its thread holds no worker state
            // once the runner returns.
            assert_eq!(borrowed.get(), 1);
            assert!(Local::current().is_none());
        }
    }

    /// A wake of an idle task queues it on the waker's worker, so a pair
    /// started on two workers converges onto the first waker's worker and stays
    /// there.
    ///
    /// The other worker parks first, and a lone queued runnable kicks no parked
    /// worker. Should that worker wake and look anyway, it cannot take either
    /// end of the pair while a wake queues it alone.
    #[test]
    fn test_chatty_pair_converges_onto_one_worker() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            let (request, mut requests) = commonware_utils::channel::mpsc::channel::<ThreadId>(1);
            let (response, mut responses) = commonware_utils::channel::mpsc::channel::<ThreadId>(1);

            // The responder starts on worker one. That worker parks only after
            // the responder's first poll returns, and the poll leaves the
            // responder idle. A wake that finds a task mid-poll leaves it on
            // its poller.
            let idle = Arc::new(AtomicBool::new(false));
            let (responder, responder_first) = spawn_elsewhere(&context, {
                let pool = context.shared.pool.clone();
                let idle = idle.clone();
                async move {
                    on_next_park(&pool, 1, ParkPoint::BeforeIdle, move || {
                        idle.store(true, Ordering::Release);
                    });

                    let mut seen = Vec::new();
                    while let Some(requester) = requests.recv().await {
                        seen.push((requester, thread::current().id()));
                        response.send(thread::current().id()).await.unwrap();
                    }

                    seen
                }
            });

            let deadline = Instant::now() + TEST_TIMEOUT;
            while !idle.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "the responder must go idle");
                std::hint::spin_loop();
            }

            // Worker one parks after its last look, which could otherwise steal
            // a lone queued end of the pair, such as the requester, which is
            // stealable while its spawn keeps it alone here.
            spin_until(|| is_waiting(&pool, 1), "worker one must park");

            // The requester starts here. Its first request moves the responder
            // here, after which each task is woken only by the other on this
            // worker while idle.
            let requester = context.child("requester").spawn(move |_| async move {
                let mut seen = Vec::new();
                for _ in 0..200 {
                    let sent_from = thread::current().id();
                    request.send(sent_from).await.unwrap();
                    let responder = responses.recv().await.unwrap();
                    seen.push((sent_from, responder));
                }

                seen
            });

            let requester_seen = requester.await.unwrap();
            let responder_seen = responder.await.unwrap();
            let home = thread::current().id();

            // The responder started on worker one, yet both ends of every
            // exchange ran on this worker.
            assert_ne!(responder_first, home);
            assert!(
                requester_seen
                    .iter()
                    .chain(&responder_seen)
                    .all(|(a, b)| *a == home && *b == home),
                "the pair must converge onto one worker"
            );
        });
    }

    /// Shutdown destroys every pending task on a worker thread, whether the
    /// root returns or panics.
    #[test]
    fn test_shutdown_destroys_tasks_on_a_worker() {
        /// Asserts that it drops on a worker thread and counts its drop.
        struct OwnedDrop(Arc<AtomicUsize>);

        impl Drop for OwnedDrop {
            fn drop(&mut self) {
                assert!(Local::current().is_some());
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        for panic_root in [false, true] {
            // Each task polls an hour-long sleep to pending and reports, so
            // every task is pending when the root returns or panics.
            let dropped = Arc::new(AtomicUsize::new(0));
            let observed = dropped.clone();
            let result = catch_unwind(AssertUnwindSafe(|| {
                Runner::new(config().with_worker_threads(NZUsize!(4))).start(
                    |context| async move {
                        let mut ready = Vec::new();
                        for _ in 0..12 {
                            let (started, receiver) = oneshot::channel();
                            ready.push(receiver);
                            let dropped = dropped.clone();
                            context.child("pending").spawn(move |context| async move {
                                let _guard = OwnedDrop(dropped);
                                let sleep = context.sleep(Duration::from_secs(3600));
                                let mut sleep = pin!(sleep);
                                assert!(futures::poll!(&mut sleep).is_pending());
                                started.send(()).unwrap();
                                sleep.await;
                            });
                        }

                        for receiver in ready {
                            receiver.await.unwrap();
                        }

                        assert!(!panic_root, "root failure");
                    },
                );
            }));

            // Only the root's panic fails the runner, and teardown dropped
            // every task on a worker.
            assert_eq!(result.is_err(), panic_root);
            assert_eq!(observed.load(Ordering::Relaxed), 12);
        }
    }

    /// A task panic on another pool worker fails the runner unless task panics
    /// are caught, and then only the task's handle sees it while the pool runs
    /// on. Either way the pool frees every task cell and leaves a clean idle
    /// state.
    #[test]
    fn test_remote_task_panic_respects_policy() {
        for catch in [false, true] {
            let kept = KeptPool::default();
            let keeper = kept.clone();
            let cfg = config()
                .with_worker_threads(NZUsize!(2))
                .with_catch_panics(catch);

            let result = catch_unwind(AssertUnwindSafe(|| {
                Runner::new(cfg).start(|context| async move {
                    keeper.keep(&context);
                    let (task, _) = spawn_elsewhere(&context, async {
                        panic!("remote ordinary task failed");
                    });

                    // A caught panic reaches only the handle, and the pool runs
                    // further tasks. An uncaught one interrupts the root while
                    // it waits.
                    if catch {
                        assert!(matches!(task.await, Err(Error::Exited)));
                        let survivor = context.child("survivor").spawn(|_| async { 7 });
                        assert_eq!(survivor.await.unwrap(), 7);
                    } else {
                        pending::<()>().await;
                    }
                });
            }));

            // Only an uncaught panic fails the runner, and the pool is clean
            // either way.
            assert_eq!(result.is_err(), !catch);
            kept.check();
        }
    }

    /// A task woken from a worker of another runtime runs on its own runtime's
    /// workers, not on the waker's.
    ///
    /// Runtime A owns the waiting task. Runtime B's worker performs the wake
    /// from inside one of its own task polls, so the current thread has a
    /// worker, but one of the wrong pool.
    #[test]
    fn test_wake_from_another_runtime_stays_in_its_own_pool() {
        // Runtime A hands the waiter's sender to runtime B, reports the
        // waiter's threads, and reports once its root is done.
        let (to_b, from_a) = mpsc::channel::<oneshot::Sender<()>>();
        let (report, reports) = mpsc::channel::<(ThreadId, ThreadId)>();
        let (to_a, from_b) = mpsc::channel::<ThreadId>();
        let a = thread::spawn(move || {
            Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
                let (wake, waiter) = oneshot::channel::<()>();
                let task = context.child("waiter").spawn(|_| async move {
                    let before = thread::current().id();
                    waiter.await.unwrap();
                    (before, thread::current().id())
                });

                // The waiter starts on this worker and waits before the root
                // runs again, so runtime B's send has a waker to wake.
                reschedule().await;
                to_b.send(wake).unwrap();
                report.send(task.await.unwrap()).unwrap();
                to_a.send(thread::current().id()).unwrap();
            });
        });

        // Runtime B sends the wake from a task on one of its workers.
        let cfg = config().with_worker_threads(NZUsize!(2));
        let sender = Runner::new(cfg).start(|context| async move {
            let wake = from_a.recv().unwrap();
            context
                .child("sender")
                .spawn(|_| async move {
                    wake.send(()).unwrap();
                    thread::current().id()
                })
                .await
                .unwrap()
        });

        let (before, after) = reports.recv().unwrap();
        let _ = from_b.recv().unwrap();
        a.join().unwrap();

        // The waiter polled on runtime A both before and after the wake.
        assert_ne!(
            after, sender,
            "the task must not poll on another runtime's worker"
        );

        assert_ne!(before, sender);
    }

    /// An ordinary task woken from a dedicated worker runs on a pool worker,
    /// not on the dedicated thread, with one pool worker and with two. A
    /// dedicated worker serves no task set.
    #[test]
    fn test_wake_from_a_dedicated_worker_goes_to_the_pool() {
        for workers in [1, 2] {
            Runner::new(config().with_worker_threads(NZUsize!(workers))).start(
                |context| async move {
                    let (wake, waiter) = oneshot::channel::<()>();
                    let task = context.child("waiter").spawn(|_| async move {
                        let before = thread::current().id();
                        waiter.await.unwrap();
                        (before, thread::current().id())
                    });

                    // The waiter polls once and waits before a dedicated task
                    // sends the wake.
                    reschedule().await;
                    let sender = context
                        .child("sender")
                        .dedicated()
                        .spawn(|_| async move {
                            wake.send(()).unwrap();
                            thread::current().id()
                        })
                        .await
                        .unwrap();

                    // The waiter polled on a pool worker before and after the
                    // wake.
                    let (before, after) = task.await.unwrap();
                    assert_ne!(before, sender);
                    assert_ne!(
                        after, sender,
                        "an ordinary task must not poll on a dedicated worker"
                    );
                },
            );
        }
    }

    /// A wake on a pool worker queues the woken task on that worker, even while
    /// another worker is parked and could take it from the global queue.
    ///
    /// Every other worker is parked when the wake happens, and a lone queued
    /// runnable kicks none, so the task waits there for the waker's poll. A
    /// worker that wakes and looks anyway cannot steal it, since a wake queued
    /// it alone.
    #[test]
    fn test_wake_on_a_pool_worker_keeps_the_task_there() {
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
            let (ready, started) = oneshot::channel::<()>();
            let (wake, woken) = oneshot::channel::<()>();
            let polled_on = Arc::new(Mutex::new(None));

            // The sleeper polls once on worker zero and waits until the wake.
            // Every worker waits first, so none looks for work and steals its
            // lone spawn.
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;
            let sleeper = context.child("sleeper").spawn({
                let polled_on = polled_on.clone();
                move |_| async move {
                    let mut ready = Some(ready);
                    let mut woken = pin!(woken);
                    poll_fn(|cx| {
                        let result = woken.as_mut().poll(cx);
                        if let Some(ready) = ready.take() {
                            assert!(result.is_pending());
                            ready.send(()).unwrap();
                        }

                        result
                    })
                    .await
                    .unwrap();

                    *polled_on.lock() = Some(thread::current().id());
                }
            });

            // Once the sleeper waits, both peers park, so either could take a
            // runnable from the global queue.
            started.await.unwrap();
            spin_until(
                || is_waiting(&pool, 1) && is_waiting(&pool, 2),
                "peer workers must park before the wake",
            );

            // The waker runs on a peer worker, wakes the sleeper into its own
            // run queue, and stays mid-poll while the third worker drains the
            // global queue and searches peer queues before parking again.
            let (woke_tx, woke_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let (waker, waker_thread) = spawn_elsewhere(&context, async move {
                let Role::Pool(index) = Local::current().unwrap().borrow().role() else {
                    unreachable!("pool worker expected");
                };

                wake.send(()).unwrap();
                woke_tx.send(index).unwrap();
                release_rx.recv_timeout(TEST_TIMEOUT).unwrap();
            });

            let waker_index = woke_rx.recv_timeout(TEST_TIMEOUT).unwrap();
            let idle_peer = 3 - waker_index;

            // A sentinel spawned from outside the pool runs on the third
            // worker, which then searches and parks again without stealing the
            // lone runnable that the wake queued.
            let (sentinel, sentinel_thread) = spawn_elsewhere(&context, async {});
            assert_ne!(sentinel_thread, waker_thread);
            sentinel.await.unwrap();
            spin_until(
                || is_waiting(&pool, idle_peer),
                "the third worker must park after searching",
            );

            // The sleeper waits for the waker's worker, which polls it once the
            // waker returns.
            assert!(polled_on.lock().is_none());
            release_tx.send(()).unwrap();
            waker.await.unwrap();
            sleeper.await.unwrap();
            assert_eq!(*polled_on.lock(), Some(waker_thread));
        });
    }

    /// A push racing a worker's park reaches it in either wait. A push before
    /// the worker publishes itself idle finds no idle bit, so the worker's look
    /// at the global queue after publishing must find it. A push after the
    /// worker finds the queue empty claims its idle bit and wakes it. Either
    /// way the worker leaves the idle set.
    #[test]
    fn test_push_racing_a_park_reaches_the_worker() {
        for point in [ParkPoint::BeforeIdle, ParkPoint::BeforeWait] {
            for in_ring in [false, true] {
                Runner::new(config().with_worker_threads(NZUsize!(2))).start(
                    |context| async move {
                        // Worker one runs a task, then parks on its futex or,
                        // holding a receive, in its io_uring wait.
                        let pool = context.shared.pool.clone();
                        let (other, _peer) = occupy_worker_one(&context, in_ring);

                        // Only worker one can start the target while the root
                        // holds this worker.
                        let started = Arc::new(Mutex::new(None));
                        let idle = Arc::new(AtomicBool::new(true));
                        on_next_park(&pool, 1, point, {
                            let context = context.child("target");
                            let started = started.clone();
                            let idle = idle.clone();
                            let pool = pool.clone();
                            move || {
                                thread::spawn(move || {
                                    context.spawn(move |_| async move {
                                        idle.store(pool.idle().is_idle(1), Ordering::SeqCst);
                                        *started.lock() = Some(thread::current().id());
                                    });
                                })
                                .join()
                                .unwrap();
                            }
                        });

                        // Waking worker one sends it through its loop to that
                        // park.
                        let _ = spawn_elsewhere(&context, async {});

                        // Worker one started the target and had left the idle
                        // set by its poll.
                        assert_eq!(wait_started(&started), other);
                        assert!(
                            !idle.load(Ordering::SeqCst),
                            "a busy worker must not stay in the idle set"
                        );
                    },
                );
            }
        }
    }

    /// A worker whose run queue never runs dry still takes from the global
    /// queue every configured interval.
    ///
    /// With one task requeuing itself, a take moves a share of the global
    /// queue, so a burst of foreign wakes waits about one interval in all
    /// rather than one interval each. With enough requeuing tasks to keep the
    /// run queue at least half full, each take moves one runnable, so the k-th
    /// wake of the burst waits at most k + 1 intervals of the other tasks'
    /// polls.
    #[test]
    fn test_busy_worker_takes_a_share_of_the_global_queue_every_interval() {
        /// Idle tasks that the burst of foreign wakes resumes.
        const WAITERS: usize = 64;

        // The tasks requeuing themselves, the most polls they make before the
        // burst has run, and whether each take moves only one runnable.
        for (requeuers, most_polls, one_per_take) in [(1, 100_000, false), (200, 10_000_000, true)]
        {
            for interval in [config().global_queue_interval().get(), 4] {
                let cfg = config().with_global_queue_interval(NZU32!(interval));
                Runner::new(cfg).start(|context| async move {
                    // Idle tasks waiting for a wake from outside the pool,
                    // polled to pending before the requeuing tasks start.
                    let polls = Arc::new(AtomicUsize::new(0));
                    let lags = Arc::new(Mutex::new(Vec::new()));
                    let mut senders = Vec::new();
                    let mut waiters = Vec::new();
                    for _ in 0..WAITERS {
                        let (sender, receiver) = oneshot::channel::<usize>();
                        senders.push(sender);
                        let lags = lags.clone();
                        let polls = polls.clone();
                        waiters.push(context.child("waiter").spawn(move |_| async move {
                            let before = receiver.await.unwrap();
                            lags.lock().push(polls.load(Ordering::Relaxed) - before);
                        }));
                    }

                    reschedule().await;

                    // Every poll of a requeuing task counts.
                    let stop = Arc::new(AtomicBool::new(false));
                    let mut tasks = Vec::new();
                    for _ in 0..requeuers {
                        let stop = stop.clone();
                        let polls = polls.clone();
                        tasks.push(context.child("requeuer").spawn(move |_| async move {
                            while !stop.load(Ordering::Relaxed) {
                                let count = polls.fetch_add(1, Ordering::Relaxed);
                                assert!(count < most_polls, "the global queue must not starve");
                                reschedule().await;
                            }
                        }));
                    }

                    reschedule().await;

                    // A thread outside the pool wakes every waiter at once,
                    // each with the poll count before the burst.
                    let before = polls.load(Ordering::Relaxed);
                    thread::spawn(move || {
                        for sender in senders {
                            sender.send(before).unwrap();
                        }
                    })
                    .join()
                    .unwrap();

                    for waiter in waiters {
                        waiter.await.unwrap();
                    }

                    stop.store(true, Ordering::Relaxed);
                    for task in tasks {
                        task.await.unwrap();
                    }

                    // Every waiter ran within its bound of requeuing polls
                    // after the burst.
                    let mut lags = lags.lock().clone();
                    assert_eq!(lags.len(), WAITERS);
                    lags.sort_unstable();
                    let interval = interval as usize;
                    for (index, lag) in lags.iter().enumerate() {
                        let bound = if one_per_take {
                            (index + 2) * interval
                        } else {
                            2 * interval
                        };

                        assert!(
                            *lag <= bound,
                            "foreign wake {index} must wait at most {bound} polls but waited {lag} \
                             with interval {interval} and {requeuers} requeuing tasks"
                        );
                    }
                });
            }
        }
    }

    /// A busy worker takes from the global queue at least every configured
    /// interval. A task queued there just after one take runs after at most the
    /// interval's other polls, none of them at 1. The chain's polls spawn
    /// threads, so they are long enough for pacing to bring the looks forward,
    /// but never closer than every other poll.
    #[test]
    fn test_busy_worker_checks_the_global_queue_every_interval() {
        /// Tasks in the chain of foreign spawns.
        const CHAIN: usize = 8;

        for interval in [1, 2, 4, config().global_queue_interval().get()] {
            let cfg = config().with_global_queue_interval(NZU32!(interval));
            Runner::new(cfg).start(|context| async move {
                // A task that requeues itself keeps this worker's run queue
                // busy.
                let polls = Arc::new(AtomicUsize::new(0));
                let stop = Arc::new(AtomicBool::new(false));
                let yielder = context.child("yielder").spawn({
                    let polls = polls.clone();
                    let stop = stop.clone();
                    move |_| async move {
                        while !stop.load(Ordering::Relaxed) {
                            polls.fetch_add(1, Ordering::Relaxed);
                            reschedule().await;
                        }
                    }
                });

                // Each task of the chain records the yielder's polls when it
                // starts.
                let (done, records) = oneshot::channel();
                chain_foreign_spawns(context.child("chain"), polls, Vec::new(), CHAIN, done);
                let records = records.await.unwrap();
                stop.store(true, Ordering::Relaxed);
                yielder.await.unwrap();

                // The first task waits for wherever the countdown stood. Each
                // later one is queued while its predecessor polls, so it waits
                // at most one interval, and at least the shortest paced
                // countdown. The runner's metrics task sleeps for ten seconds
                // after its first poll, so it takes none of those polls.
                assert_eq!(records.len(), CHAIN);
                let shortest = interval.min(MIN_SPAN) as usize - 1;
                for pair in records.windows(2) {
                    let waited = pair[1] - pair[0];
                    assert!(
                        (shortest..interval as usize).contains(&waited),
                        "interval {interval}: waited {waited}"
                    );
                }
            });
        }
    }

    /// A busy worker whose polls are long looks at the global queue sooner than
    /// the interval. Each poll of the yielder spins for a millisecond, so once
    /// two readings have timed its polls, a forced look comes every
    /// [`MIN_SPAN`] picks, and each task of a chain of foreign spawns, queued
    /// while its predecessor polls, waits for at most that many of the
    /// yielder's polls.
    #[test]
    fn test_long_polls_bring_the_global_look_forward() {
        /// Tasks in the chain of foreign spawns.
        const CHAIN: usize = 6;
        /// How long each poll of the yielder runs.
        const POLL: Duration = Duration::from_millis(1);
        Runner::new(config()).start(|context| async move {
            let yielder = LongPoller::spawn(&context, POLL);
            let (done, records) = oneshot::channel();
            chain_foreign_spawns(
                context.child("chain"),
                yielder.counter(),
                Vec::new(),
                CHAIN,
                done,
            );
            let records = records.await.unwrap();
            yielder.stop().await;

            // A first reading that no idle wait precedes only starts the
            // measurement, so the first two tasks can wait up to an interval
            // each. The second reading has timed the yielder's polls.
            assert_eq!(records.len(), CHAIN);
            for (index, pair) in records.windows(2).enumerate().skip(1) {
                let waited = pair[1] - pair[0];
                assert!(
                    waited <= MIN_SPAN as usize,
                    "task {} waited {waited} polls",
                    index + 1
                );
            }
        });
    }

    /// An idle wait does not read as long polls. A worker of short polls that
    /// waits idle for far longer than an interval of them keeps its countdown
    /// near the interval when work resumes, rather than looking at the global
    /// queue every other pick until the pace recovers.
    ///
    /// Each round runs a chain of foreign spawns beside a yielder after an idle
    /// wait. The first task of the chain is taken by the first reading after
    /// the wait, and the second waits for the countdown that reading leaves. A
    /// wait read as polls would cut it to one. That reading also times the
    /// root's start of the round and any preemption, so it can cut the span a
    /// little on a busy host, and most rounds, not all, must keep over a
    /// quarter of the interval.
    #[test]
    fn test_idle_wait_does_not_pace_the_global_look() {
        /// Tasks in each chain of foreign spawns. Those after the second let a
        /// span cut by the host recover before the next wait.
        const CHAIN: usize = 4;
        /// Rounds after an idle wait.
        const ROUNDS: usize = 5;
        let interval = config().global_queue_interval().get();
        Runner::new(config()).start(|context| async move {
            let mut gaps = Vec::new();
            for round in 0..=ROUNDS {
                let yielder = LongPoller::spawn(&context, Duration::ZERO);
                let records =
                    chain_quick_foreign_spawns(context.child("chain"), yielder.counter(), CHAIN)
                        .await;
                yielder.stop().await;
                if round > 0 {
                    gaps.push(records[1] - records[0]);
                }

                // Each round leaves a reading behind. The worker then waits
                // idle for as long as twenty intervals of polls a millisecond
                // long would take.
                context.sleep(Duration::from_millis(20)).await;
            }

            // A kept countdown waits out the other polls of about an interval,
            // or of several if the helper spawned the second task late. One cut
            // by the wait waits out a few, unless the helper was later still.
            let kept = gaps
                .iter()
                .filter(|&&waited| waited > interval as usize / 4);
            assert!(
                kept.count() > ROUNDS / 2,
                "interval {interval}: waited {gaps:?}"
            );
        });
    }

    /// A stream of foreign wakes reaches workers that each poll one
    /// long-running requeuer. A paced take moves a share, so a burst drains in
    /// a few of the requeuers' polls rather than one wake per forced look: the
    /// k-th wake waits a bounded number of polls longer than the first wake its
    /// worker runs, not about k.
    ///
    /// Each wake's wait counts the polls of the requeuer on the worker that
    /// runs it, from just before its own send. A host that preempts a worker or
    /// the sending thread stops that count with it, so it cannot stretch the
    /// wait. A worker that the warm-up left unpaced starts late, but drains
    /// what it takes as fast, so the bound applies to the waits beyond each
    /// worker's first. A wake can still land behind a share taken before a
    /// preemption, so all but an eighth of the wakes, not all, must meet the
    /// bound.
    #[test]
    fn test_burst_behind_lone_long_pollers_waits_a_bounded_time() {
        /// Idle tasks that the burst of foreign wakes resumes.
        const WAITERS: usize = 64;
        /// Foreign spawns that pace both workers before the burst.
        const WARMUP: usize = 100;
        /// How long each poll of a requeuer runs.
        const POLL: Duration = Duration::from_micros(300);
        /// The most polls of its worker's requeuer a wake of the burst may wait
        /// beyond the shortest wait on that worker. Taking one wake per forced
        /// look would let the last on each worker wait about half of
        /// [`WAITERS`] more.
        const BOUND: usize = 16;

        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            // Each requeuer's polls, by the thread of the worker it runs on.
            let polls = Arc::new(Mutex::new(HashMap::<ThreadId, usize>::new()));

            // Idle tasks waiting for a wake from outside the pool, all polled
            // to pending before the requeuers start.
            let pending = Arc::new(AtomicUsize::new(0));
            let lags = Arc::new(Mutex::new(Vec::new()));
            let mut senders = Vec::new();
            let mut waiters = Vec::new();
            for _ in 0..WAITERS {
                let (sender, receiver) = oneshot::channel::<HashMap<ThreadId, usize>>();
                senders.push(sender);
                let lags = lags.clone();
                let polls = polls.clone();
                let pending = pending.clone();
                waiters.push(context.child("waiter").spawn(move |_| async move {
                    pending.fetch_add(1, Ordering::Relaxed);
                    let before = receiver.await.unwrap();
                    let worker = thread::current().id();
                    let now = polls.lock().get(&worker).copied().unwrap_or(0);
                    let lag = now - before.get(&worker).copied().unwrap_or(0);
                    lags.lock().push((worker, lag));
                }));
            }

            let deadline = Instant::now() + TEST_TIMEOUT;
            while pending.load(Ordering::Relaxed) < WAITERS {
                assert!(Instant::now() < deadline, "every waiter must poll once");
                reschedule().await;
            }

            // One requeuer on worker one, started from outside, and one on this
            // worker, each spinning through every poll.
            async fn requeuer(polls: Arc<Mutex<HashMap<ThreadId, usize>>>, stop: Arc<AtomicBool>) {
                while !stop.load(Ordering::Relaxed) {
                    let end = Instant::now() + POLL;
                    while Instant::now() < end {
                        std::hint::spin_loop();
                    }
                    *polls.lock().entry(thread::current().id()).or_default() += 1;
                    reschedule().await;
                }
            }
            let stop = Arc::new(AtomicBool::new(false));
            let (other, _) = spawn_elsewhere(&context, requeuer(polls.clone(), stop.clone()));
            let local = context.child("requeuer").spawn({
                let polls = polls.clone();
                let stop = stop.clone();
                move |_| requeuer(polls, stop)
            });

            // A stream of foreign spawns gives both workers readings of their
            // long polls, so their forced looks are paced before the burst. The
            // root awaits the producer rather than joining it, so worker zero
            // polls its requeuer and takes readings meanwhile.
            let warmup = context.child("warmup");
            let (done, finished) = oneshot::channel();
            let producer = thread::spawn(move || {
                let handles: Vec<_> = (0..WARMUP)
                    .map(|_| {
                        thread::sleep(Duration::from_micros(500));
                        warmup.child("foreign").spawn(|_| async {})
                    })
                    .collect();
                assert!(done.send(handles).is_ok(), "the root awaits the handles");
            });
            for handle in finished.await.unwrap() {
                handle.await.unwrap();
            }
            producer.join().unwrap();

            thread::spawn(move || {
                for sender in senders {
                    sender.send(polls.lock().clone()).unwrap();
                }
            })
            .join()
            .unwrap();
            for waiter in waiters {
                waiter.await.unwrap();
            }
            stop.store(true, Ordering::Relaxed);
            other.await.unwrap();
            local.await.unwrap();

            let lags = lags.lock().clone();
            assert_eq!(lags.len(), WAITERS);
            let mut first = HashMap::new();
            for &(worker, lag) in &lags {
                let least = first.entry(worker).or_insert(lag);
                *least = lag.min(*least);
            }
            let late = lags
                .iter()
                .filter(|(worker, lag)| lag - first[worker] > BOUND)
                .count();
            assert!(
                late <= WAITERS / 8,
                "{late} wakes of the burst waited over {BOUND} polls of their worker's requeuer \
                 longer than its first: {lags:?}"
            );
        });
    }

    /// A busy worker whose polls are short keeps the configured interval. After
    /// a first chain of foreign spawns has given it readings, each task of a
    /// second chain waits for about an interval of the yielder's polls. A host
    /// that preempts the worker reads as a long poll and cuts the next few
    /// gaps, until short polls have doubled the span back, so half the gaps,
    /// not all, must keep the interval.
    #[test]
    fn test_short_polls_keep_the_global_look_at_the_interval() {
        /// Tasks in each chain of foreign spawns.
        const CHAIN: usize = 13;
        let interval = config().global_queue_interval().get();
        Runner::new(config()).start(|context| async move {
            let yielder = LongPoller::spawn(&context, Duration::ZERO);
            let mut records = Vec::new();
            for _ in 0..2 {
                records =
                    chain_quick_foreign_spawns(context.child("chain"), yielder.counter(), CHAIN)
                        .await;
            }
            yielder.stop().await;

            // A kept gap waits out the other polls of a whole interval, or of
            // several if the helper spawned the next task late. Paced looks
            // would come every few polls.
            assert_eq!(records.len(), CHAIN);
            let gaps: Vec<usize> = records.windows(2).map(|pair| pair[1] - pair[0]).collect();
            let kept = gaps
                .iter()
                .filter(|&&waited| waited >= interval as usize - 1);
            assert!(
                kept.count() >= gaps.len() / 2,
                "interval {interval}: waited {gaps:?}"
            );
        });
    }

    /// Callbacks that take twice [`BATCH_TIME`] every turn shrink the batch of
    /// a task that requeues itself after short polls to one poll, since the
    /// batch's time cannot tell those callbacks from its polls, and the batch
    /// grows back to [`BATCH_SIZE`] once the callbacks are short again.
    #[test]
    fn test_slow_callbacks_shrink_the_batch_until_they_end() {
        /// Turns measured in each phase, after as many that let the size
        /// settle.
        const TURNS: usize = 20;

        /// A waker whose destruction, in a callback batch, spins for twice
        /// `BATCH_TIME`.
        struct Slow;

        // The destructor is the slow callback, which Waker::noop cannot model.
        #[allow(clippy::manual_noop_waker)]
        impl Wake for Slow {
            fn wake(self: Arc<Self>) {}
        }

        impl Drop for Slow {
            fn drop(&mut self) {
                let began = Instant::now();

                while began.elapsed() < 2 * BATCH_TIME {
                    std::hint::spin_loop();
                }
            }
        }

        Runner::new(config()).start(|context| async move {
            let requeuer = context.child("requeuer").spawn(|_| async move {
                // The longest run of polls that share one service time, over
                // the measured turns with slow callbacks and then without.
                let mut longest = [0; 2];

                for (phase, slow) in [true, false].into_iter().enumerate() {
                    let (mut turn, mut run, mut turns) = (None, 0, 0);

                    while turns < 2 * TURNS {
                        let current = timers::tests::turn();

                        if current == turn {
                            run += 1;
                        } else {
                            (turn, run) = (current, 1);
                            turns += 1;

                            // The first poll of a turn queues a slow callback,
                            // which runs before the turn's pass.
                            if slow {
                                let waker = Waker::from(Arc::new(Slow));
                                Local::current().unwrap().borrow_mut().defer_drop(waker);
                            }
                        }

                        if turns > TURNS {
                            longest[phase] = longest[phase].max(run);
                        }

                        reschedule().await;
                    }
                }

                longest
            });

            let [slow, fast] = requeuer.await.unwrap();
            assert_eq!(slow, 1, "longest batch beside slow callbacks");
            assert_eq!(fast, BATCH_SIZE, "longest batch once they ended");
        });
    }

    /// A batch that polls its full size sets the next one's so that a turn
    /// lasts about [`BATCH_TIME`]: it shrinks at once, grows at most twofold,
    /// and stays between one poll and [`BATCH_SIZE`]. A batch that ends before
    /// its limit, or the first after an idle wait, changes nothing.
    #[test]
    fn test_batches_pace_full_batches_by_time() {
        /// Time each long poll takes.
        const POLL: Duration = Duration::from_micros(100);

        let mut batches = Batches::new();
        let mut at = Instant::now();
        batches.pass(at);

        // Short polls keep full batches.
        let short = Duration::from_micros(1);
        run_batch(
            &mut batches,
            &mut at,
            usize::MAX,
            BATCH_SIZE as u32 * short,
            None,
        );
        assert_eq!(batches.size, BATCH_SIZE);

        // A full batch of long polls shrinks the size at once to those that
        // fit.
        run_batch(
            &mut batches,
            &mut at,
            usize::MAX,
            BATCH_SIZE as u32 * POLL,
            None,
        );
        let paced = (BATCH_TIME.as_micros() / POLL.as_micros()) as usize;
        assert_eq!(batches.size, paced);

        // A batch that ends before its limit, however long it took, and the
        // first batch after an idle wait leave the size.
        run_batch(&mut batches, &mut at, 2, 100 * POLL, None);
        assert_eq!(batches.size, paced);
        batches.rest();
        run_batch(&mut batches, &mut at, usize::MAX, 100 * POLL, None);
        assert_eq!(batches.size, paced);

        // Polls far longer than the target leave one poll.
        run_batch(&mut batches, &mut at, usize::MAX, 100 * POLL, None);
        assert_eq!(batches.size, 1);

        // Short polls grow the size at most twofold per full batch, up to the
        // maximum.
        for size in [2, 4, 8, 16, 32, 64, 64] {
            run_batch(&mut batches, &mut at, usize::MAX, short, None);
            assert_eq!(batches.size, size);
        }
    }

    /// A deadline caps a batch at the polls that fit before it after the latest
    /// pass, at the time per poll of the latest timed batch, once a batch has
    /// been timed. A batch that the cap ends is timed too: it shrinks the size
    /// when its polls turned long, so a worker whose every batch a deadline
    /// caps does not keep a size that long polls stretch over milliseconds, but
    /// it never grows the size.
    #[test]
    fn test_batches_cap_at_the_next_deadline() {
        let mut batches = Batches::new();
        let mut at = Instant::now();
        batches.pass(at);

        // Before any batch is timed, a near deadline leaves the paced size.
        let us = Duration::from_micros(1);
        assert_eq!(batches.limit(|| Some(at + us)), BATCH_SIZE);

        // After a full batch of 1 us polls, a deadline 10 us after the pass
        // fits 10 polls. One at the pass, or beyond the batch, leaves the size.
        run_batch(
            &mut batches,
            &mut at,
            usize::MAX,
            BATCH_SIZE as u32 * us,
            None,
        );
        assert_eq!(batches.size, BATCH_SIZE);
        assert_eq!(batches.limit(|| Some(at + 10 * us)), 10);
        assert_eq!(batches.limit(|| Some(at)), BATCH_SIZE);
        assert_eq!(batches.limit(|| Some(at + 1000 * us)), BATCH_SIZE);

        // The polls turn long in a batch that the cap ends: its 10 polls of
        // 500 us shrink the size to one.
        let deadline = at + 10 * us;
        run_batch(
            &mut batches,
            &mut at,
            usize::MAX,
            10 * 500 * us,
            Some(deadline),
        );
        assert_eq!(batches.size, 1);
        assert_eq!(batches.limit(|| Some(at + 2000 * us)), 1);

        // Once full batches of short polls have grown the size again, a batch
        // the cap ends early never grows it, however short its polls.
        run_batch(&mut batches, &mut at, usize::MAX, us, None);
        run_batch(&mut batches, &mut at, usize::MAX, us, None);
        assert_eq!(batches.size, 4);
        let deadline = at + us;
        run_batch(
            &mut batches,
            &mut at,
            usize::MAX,
            Duration::from_nanos(2),
            Some(deadline),
        );
        assert_eq!(batches.timed.0, 2);
        assert_eq!(batches.size, 4);

        // After an idle wait, the batch is neither capped nor timed.
        batches.rest();
        assert_eq!(batches.limit(|| Some(at + us)), 4);
    }

    /// A batch that went past its limit, as one does while the run queue is
    /// full, is timed by the polls it made. It shrinks the size when they were
    /// long, and grows it at most twofold when they were short, not in
    /// proportion to its polls.
    #[test]
    fn test_batches_time_a_batch_past_its_limit() {
        /// Time each long poll takes.
        const POLL: Duration = Duration::from_micros(100);

        let mut batches = Batches::new();
        let mut at = Instant::now();
        batches.pass(at);

        // Polls longer than the target leave one poll.
        run_batch(&mut batches, &mut at, usize::MAX, 100 * BATCH_TIME, None);
        assert_eq!(batches.size, 1);

        // Sixteen short polls against a limit of one only double the size.
        let mut overrun = |batches: &mut Batches, polled: usize, took| {
            let limit = batches.limit(|| None);
            assert!(polled > limit);
            batches.end(polled, limit);
            at += took;
            batches.pass(at);
        };

        for size in [2, 4, 8] {
            overrun(&mut batches, 16, Duration::from_micros(16));
            assert_eq!(batches.timed, (16, 16_000));
            assert_eq!(batches.size, size);
        }

        // Long polls past the limit shrink the size to those that fit.
        overrun(&mut batches, 16, 16 * POLL);
        let paced = (BATCH_TIME.as_micros() / POLL.as_micros()) as usize;
        assert_eq!(batches.size, paced);
    }

    /// A task that sleeps again right after each wake, for a period of two
    /// paced turns, beside a task that requeues itself after short polls, wakes
    /// within a few of those polls of each deadline. Its sleep comes due within
    /// a batch, and the batch ends at the deadline rather than at its paced
    /// size. Otherwise each deadline would fall just after a pass, a few polls
    /// after the one that fired the previous sleep, and every wake would wait a
    /// whole batch, about `BATCH_TIME / POLL` polls.
    ///
    /// Lateness is counted in the requeuing task's polls that start at or after
    /// the deadline before the wake, not in time, so a slow or preempted host,
    /// which stretches the polls and the batch alike, leaves the count alone.
    #[test]
    fn test_periodic_sleep_ends_the_batch_at_its_deadline() {
        /// Time each poll of the requeuing task spins.
        const POLL: Duration = Duration::from_micros(20);

        /// Sleeps measured, after as many that let the batch size settle.
        const SLEEPS: usize = 40;

        Runner::new(config()).start(|context| async move {
            // When each poll of the requeuing task started, in order, since the
            // only worker runs it and the sleeper alike.
            let starts = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let spinner = context.child("spinner").spawn({
                let (starts, stop) = (starts.clone(), stop.clone());
                move |_| async move {
                    while !stop.load(Ordering::Relaxed) {
                        let began = Instant::now();
                        starts.lock().push(began);

                        while began.elapsed() < POLL {
                            std::hint::spin_loop();
                        }

                        reschedule().await;
                    }
                }
            });

            let period = 2 * BATCH_TIME;
            let sleeper = context.child("sleeper").spawn({
                let starts = starts.clone();
                move |context| async move {
                    let mut late = Vec::new();

                    for _ in 0..2 * SLEEPS {
                        let deadline = Instant::now() + period;
                        context.sleep(period).await;
                        let starts = starts.lock();
                        let before = starts.partition_point(|start| *start < deadline);
                        late.push(starts.len() - before);
                    }

                    late
                }
            });

            let mut late = sleeper.await.unwrap().split_off(SLEEPS);
            stop.store(true, Ordering::Relaxed);
            spinner.await.unwrap();

            // Behind a whole batch, the median would be about 25 polls.
            late.sort_unstable();
            let median = late[SLEEPS / 2];
            assert!(median <= 6, "median lateness of {median} polls");
        });
    }

    /// A storm of sleeps due at once beside a task whose every poll outlasts
    /// the backlog slice. Each expiry pass fires one budget, about one group's
    /// worth, and each group completes its other sleeps early once woken. While
    /// the storm drains, each pass leaves sleeps behind, so the slice ends each
    /// batch after one long poll and every group after the first waits for
    /// about one of them, not a paced batch. Once the storm has drained, a pass
    /// that reaches every due deadline clears the backlog, possibly after a few
    /// more sliced passes while a stale bucket bound stays early, and the long
    /// polls get paced batches again.
    #[test]
    fn test_expiry_backlog_keeps_pace_with_long_polls() {
        /// Groups of sleeps, each owned by one task.
        const GROUPS: usize = 4;

        /// Offset to the storm's deadline, kept below the ten-second metrics
        /// interval and crossed by advancing the service clock once every group
        /// has registered and the long polls' batches are paced.
        const LEAD: Duration = Duration::from_secs(5);

        /// Turns the spinner starts alone after the last group registers,
        /// before the clock advances. A full batch of its polls between two of
        /// them is timed, so the batches after it are paced.
        const WARMUP: usize = 3;

        /// Long polls measured after the storm, enough to span paced batches
        /// after several cut short while the backlog lingers.
        const MEASURED: usize = 4 * BATCH_SIZE;

        // Restore the service clock, which the test advances.
        let _clock = timers::tests::reset_clock_on_drop();
        Runner::new(config()).start(|context| async move {
            // A task that requeues itself after polling for twice the slice. It
            // measures the longest run of its polls that share one service
            // time, so no pass came between them, while the storm drains and in
            // the turns that start after it has drained. The storm drains from
            // the first completion of a sleep until no group is left. It also
            // advances the service clock to the storm's deadline.
            let draining = Arc::new(AtomicBool::new(false));
            let left = Arc::new(AtomicUsize::new(GROUPS));
            let registered = Arc::new(AtomicUsize::new(0));
            let spinner = LongPoller::spawn_until(
                &context,
                2 * BACKLOG_SLICE,
                (Runs::default(), 0, None, 0usize, 0usize, 0usize),
                {
                    let draining = draining.clone();
                    let left = left.clone();
                    let registered = registered.clone();
                    move |(runs, turns, drained, storm, after, measured)| {
                        let (turn, run) = runs.count();
                        if *turns < WARMUP {
                            if run == 1 && registered.load(Ordering::Relaxed) == GROUPS {
                                *turns += 1;
                                if *turns == WARMUP {
                                    timers::tests::advance_clock(LEAD);
                                }
                            }

                            return false;
                        }

                        if left.load(Ordering::Relaxed) == 0 {
                            if turn != *drained.get_or_insert(turn) {
                                *after = run.max(*after);
                                *measured += 1;
                            }
                        } else if draining.load(Ordering::Relaxed) {
                            *storm = run.max(*storm);
                        }

                        *measured == MEASURED
                    }
                },
            );

            // Each group registers two budgets of sleeps in one poll on the
            // only worker, all at one deadline, then awaits them in order.
            let deadline = SystemTime::now() + LEAD;
            let groups: Vec<_> = (0..GROUPS)
                .map(|_| {
                    let draining = draining.clone();
                    let left = left.clone();
                    let registered = registered.clone();
                    context.child("group").spawn(move |context| async move {
                        // Register every sleep in one poll.
                        let mut sleeps: Vec<_> = (0..2 * BUDGET)
                            .map(|_| context.sleep_until(deadline))
                            .collect();

                        poll_fn(|cx| {
                            for sleep in &mut sleeps {
                                assert!(
                                    sleep.poll_unpin(cx).is_pending(),
                                    "the storm's deadline passed before its group registered"
                                );
                            }

                            registered.fetch_add(1, Ordering::Relaxed);
                            Poll::Ready(())
                        })
                        .await;

                        for sleep in sleeps {
                            sleep.await;
                            draining.store(true, Ordering::Relaxed);
                        }

                        left.fetch_sub(1, Ordering::Relaxed);
                    })
                })
                .collect();

            for group in groups {
                group.await.unwrap();
            }

            let (_, _, _, storm, after, _) = spinner.finish().await;

            // While the storm drained, the slice ended every batch after one
            // long poll, behind at most one short poll of a group. A paced
            // batch would hold about `BATCH_TIME` of them.
            assert!(
                (1..=2).contains(&storm),
                "longest run of long polls between passes while the storm drained: {storm}"
            );

            // A pass soon after the storm cleared the backlog, so the batches
            // between later passes are paced to about `BATCH_TIME`, not cut to
            // a slice, and no longer.
            let paced = (BATCH_TIME.as_micros() / (2 * BACKLOG_SLICE.as_micros())) as usize;
            assert!(
                (2..=paced).contains(&after),
                "longest run of long polls between passes in {MEASURED} after the storm: {after}"
            );
        });
    }

    /// A storm of request deadlines due at once beside a task whose every poll
    /// outlasts the backlog slice. Each expiry pass times out one budget of
    /// requests. While the storm drains, each pass leaves requests behind, so
    /// the slice ends each batch after one long poll and each further budget
    /// waits for about one of them, not a paced batch. Queued requests time out
    /// without the kernel. In-flight ones retire through their cancelled
    /// operations' CQEs, which a busy turn reaps up to a budget of.
    #[test]
    fn test_deadline_backlog_keeps_pace_with_long_polls() {
        /// Requests in the storm, three budgets.
        const REQUESTS: usize = 3 * BUDGET as usize;

        /// Offset to the storm's deadline, crossed by advancing the service
        /// clock once every request is queued or in flight.
        const LEAD: Duration = Duration::from_secs(5);

        /// Receives without a deadline registered ahead of the storm. A pass
        /// stages at most [`MAX_FLUSHES`] requests through the one-entry SQ.
        const FILLERS: usize = 4 * BUDGET as usize;

        /// Passes until the storm has drained: one that installs its deadlines
        /// and one for each budget of requests.
        const PASSES: usize = 1 + REQUESTS / BUDGET as usize;

        // Those passes stage at most half of the fillers.
        const _: () = assert!(2 * PASSES * MAX_FLUSHES <= FILLERS);

        // Run the storm with its requests `queued` behind a one-entry SQ, or in
        // flight on a ring of `size`.
        let storm = |queued: bool, size: u32| {
            // With `queued`, the fillers keep the storm's requests queued
            // behind the one-entry SQ, so they time out without the kernel.
            // Otherwise every request reaches the kernel, and each timeout
            // needs a cancellation.
            let (cfg, fillers) = if queued {
                (config().with_ring_size(NZU32!(1)), FILLERS)
            } else {
                (config().with_ring_size(NZU32!(size)), 0)
            };

            // Restore the service clock, which the storm advances.
            let _clock = timers::tests::reset_clock_on_drop();
            Runner::new(cfg).start(move |context| async move {
                let draining = Arc::new(AtomicBool::new(false));
                let spinner = spin_while_draining(&context, draining.clone());

                // Receives on a socket that never has data, registered in one
                // poll on the only worker, all but the fillers at one deadline.
                let (socket, _peer) = UnixStream::pair().unwrap();
                let fd: Arc<OwnedFd> = Arc::new(socket.into());
                let receive = move |deadline| {
                    Operation::register(Request::Recv(RecvRequest {
                        fd: fd.clone(),
                        buf: IoBufMut::zeroed(1),
                        offset: 0,
                        len: 1,
                        exact: true,
                        deadline,
                    }))
                };

                let storm = context.child("storm").spawn({
                    move |_| async move {
                        let _fillers: Vec<_> = (0..fillers).map(|_| receive(None)).collect();
                        let deadline = Instant::now() + LEAD;
                        let requests: Vec<_> =
                            (0..REQUESTS).map(|_| receive(Some(deadline))).collect();

                        // Without fillers, every request reaches the kernel
                        // before the service clock advances to the deadline, so
                        // each timeout needs a cancellation.
                        if !queued {
                            let in_flight = || {
                                let local = Local::current().unwrap();
                                let local = local.borrow();
                                in_flight(local.driver())
                            };

                            while in_flight() < REQUESTS {
                                assert!(Instant::now() < deadline, "the storm missed its deadline");
                                reschedule().await;
                            }
                        }

                        // A pass must install the deadlines before the clock
                        // steps past them, since one that finds a new deadline
                        // already due times its request out at once, outside
                        // the expiry budget.
                        let turn = timers::tests::turn();
                        while timers::tests::turn() == turn {
                            assert!(Instant::now() < deadline, "the storm missed its deadline");
                            reschedule().await;
                        }

                        timers::tests::advance_clock(LEAD);

                        // The storm drains from the first timeout to the last.
                        for request in requests {
                            assert!(matches!(
                                request.await,
                                Ok(RequestOutput::Recv(Err((_, Error::Timeout))))
                            ));

                            draining.store(true, Ordering::Relaxed);
                        }

                        draining.store(false, Ordering::Relaxed);
                    }
                });

                storm.await.unwrap();
                let (_, longest) = spinner.stop().await;

                // While the storm drained, the slice ended every batch after
                // one long poll, behind at most one short poll of the storm's
                // task.
                assert!(
                    (1..=2).contains(&longest),
                    "longest run of long polls between passes while the storm \
                     (queued: {queued}) drained: {longest}"
                );
            });
        };

        // Run once with the requests queued, then in flight on rings of several
        // sizes.
        storm(true, 1);
        for size in [8, 16, 128] {
            storm(false, size);
        }
    }

    /// A deadline storm of in-flight receives, as in
    /// [`test_deadline_backlog_keeps_pace_with_long_polls`], whose cancelled
    /// completions share the kernel's task work with unrelated ready receives.
    /// After the last deadline expires and every cancellation is submitted, the
    /// turn that stops at its budget leaves completions in the kernel. The next
    /// pass must still follow a slice, not a paced batch of long polls.
    #[test]
    fn test_deadline_backlog_keeps_pace_with_extra_completions() {
        /// Requests in the storm, three budgets.
        const REQUESTS: usize = 3 * BUDGET as usize;

        /// Unrelated receives made ready as the storm begins to time out.
        const EXTRA: usize = 40;

        /// Offset to the storm's deadline, crossed by advancing the service
        /// clock once every request has reached the kernel.
        const LEAD: Duration = Duration::from_secs(5);

        for size in [128, 1024] {
            // Restore the service clock, which the storm advances.
            let _clock = timers::tests::reset_clock_on_drop();
            Runner::new(config().with_ring_size(NZU32!(size))).start(move |context| async move {
                let draining = Arc::new(AtomicBool::new(false));
                let spinner = spin_while_draining(&context, draining.clone());

                // Build a receive of one byte on `fd`.
                let receive = |fd: Arc<OwnedFd>, deadline| {
                    Operation::register(Request::Recv(RecvRequest {
                        fd,
                        buf: IoBufMut::zeroed(1),
                        offset: 0,
                        len: 1,
                        exact: true,
                        deadline,
                    }))
                };

                // The storm, run beside the spinner.
                let storm = context.child("storm").spawn({
                    move |_| async move {
                        // The storm's receives share a socket that never has
                        // data.
                        let (socket, _peer) = UnixStream::pair().unwrap();
                        let fd: Arc<OwnedFd> = Arc::new(socket.into());
                        let deadline = Instant::now() + LEAD;
                        let requests: Vec<_> = (0..REQUESTS)
                            .map(|_| receive(fd.clone(), Some(deadline)))
                            .collect();

                        // Unrelated receives, each on its own socket.
                        let mut peers = Vec::new();
                        let mut extra = Vec::new();
                        for _ in 0..EXTRA {
                            let (socket, peer) = UnixStream::pair().unwrap();
                            extra.push(receive(Arc::new(socket.into()), None));
                            peers.push(peer);
                        }

                        // Every request reaches the kernel before the deadline.
                        let in_flight = || {
                            let local = Local::current().unwrap();
                            let local = local.borrow();
                            in_flight(local.driver())
                        };

                        while in_flight() < REQUESTS + EXTRA {
                            assert!(Instant::now() < deadline, "the storm missed its deadline");
                            reschedule().await;
                        }

                        timers::tests::advance_clock(LEAD);

                        // The storm drains from the first timeout until the
                        // unrelated receives complete. Once the first times
                        // out, make the unrelated receives ready.
                        for request in requests {
                            assert!(matches!(
                                request.await,
                                Ok(RequestOutput::Recv(Err((_, Error::Timeout))))
                            ));

                            if !draining.swap(true, Ordering::Relaxed) {
                                for peer in &mut peers {
                                    peer.write_all(b"x").unwrap();
                                }
                            }
                        }

                        // The unrelated receives complete with their bytes.
                        for request in extra {
                            assert!(matches!(request.await, Ok(RequestOutput::Recv(Ok(_)))));
                        }

                        draining.store(false, Ordering::Relaxed);
                    }
                });

                // Wait for the storm, then stop the spinner.
                storm.await.unwrap();
                let (_, longest) = spinner.stop().await;

                // While the storm drained, the slice ended every batch after
                // one long poll, behind at most one short poll of the storm's
                // task.
                assert!(
                    (1..=2).contains(&longest),
                    "longest run of long polls between passes while the storm \
                     (size: {size}) drained: {longest}"
                );
            });
        }
    }

    /// A task that completes on a worker other than the one that spawned it
    /// leaves the task set there.
    ///
    /// It is spawned and first polled here while worker one is parked, and
    /// later woken on worker one only once this worker is parked, by a waker
    /// that then waits idle for its final poll. Each time it is its worker's
    /// lone runnable and kicks no parked worker, so no other worker can steal
    /// it.
    #[test]
    fn test_task_completing_away_from_its_spawner_retires() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            // The traveller starts on this worker and waits, registered in the
            // task set.
            let pool = context.shared.pool.clone();
            let tasks = || context.shared.tasks.live();
            every_worker_waits(&pool).await;
            let baseline = tasks();
            let (finish, finished) = oneshot::channel::<()>();
            let (polled, final_poll) = oneshot::channel::<()>();
            let task = context.child("traveller").spawn(|_| async move {
                let spawned_on = thread::current().id();
                finished.await.unwrap();
                polled.send(()).unwrap();
                (spawned_on, thread::current().id())
            });

            reschedule().await;
            assert_eq!(tasks(), baseline + 1);

            // A task on another worker wakes the traveller into that worker's
            // run queue.
            let (waker, other) = spawn_elsewhere(&context, async move {
                spin_until(|| is_waiting(&pool, 0), "worker zero must park");
                finish.send(()).unwrap();
                final_poll.await.unwrap();
            });

            waker.await.unwrap();

            // The traveller completed on the waker's worker.
            let (spawned_on, completed_on) = task.await.unwrap();
            assert_eq!(spawned_on, thread::current().id());
            assert_eq!(completed_on, other);

            // The handle resolves inside the final poll, and the worker removes
            // the task once that poll returns.
            let deadline = Instant::now() + TEST_TIMEOUT;
            while tasks() != baseline {
                assert!(Instant::now() < deadline, "a completed task must retire");
                reschedule().await;
            }
        });
    }

    /// Shutdown while a task's poll runs on another worker. That poll can still
    /// forward a receive registered on worker zero, whose mailbox stays open
    /// until every pool worker has finished polling, and poll a sleep
    /// registered there, whose timers stay open as long. Teardown leaves the
    /// future to the poller. The poller drops it on its own thread once the
    /// poll returns.
    #[test]
    fn test_shutdown_while_a_task_is_mid_poll_on_another_worker() {
        /// Asserts that it drops on a worker thread and records that thread.
        struct Dropped(Arc<Mutex<Option<ThreadId>>>);

        impl Drop for Dropped {
            fn drop(&mut self) {
                assert!(Local::current().is_some());
                *self.0.lock() = Some(thread::current().id());
            }
        }

        // Record where the future dropped and polled, and what its receive and
        // sleep returned in the poll that outlived teardown.
        let dropped = Arc::new(Mutex::new(None));
        let polled = Arc::new(Mutex::new(None));
        let forwarded = Arc::new(Mutex::new(None::<(String, String)>));
        let (socket, peer) = UnixStream::pair().unwrap();
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| {
            let dropped = dropped.clone();
            let polled = polled.clone();
            let forwarded = forwarded.clone();
            async move {
                // Registered on worker zero by these first polls. The silent
                // peer keeps the receive pending.
                let mut receive = Operation::register(Request::Recv(RecvRequest {
                    fd: Arc::new(socket.into()),
                    buf: IoBufMut::with_capacity(1),
                    offset: 0,
                    len: 1,
                    exact: true,
                    deadline: None,
                }));
                let mut sleep = Box::pin(context.sleep(Duration::from_secs(3600)));
                assert!(futures::poll!(&mut receive).is_pending());
                assert!(futures::poll!(&mut sleep).is_pending());

                // Registered without a handle, so no abort can end the task.
                // Only teardown's clear can, while the poll runs.
                let shared = context.shared.clone();
                let this: Arc<OnceLock<Task>> = Arc::new(OnceLock::new());
                let future = {
                    let shared = shared.clone();
                    let this = this.clone();
                    let guard = Dropped(dropped);
                    let started = polled.clone();
                    poll_fn(move |_| {
                        let _ = &guard;
                        *started.lock() = Some(thread::current().id());
                        wait_for_drain(&shared.pool, this.get().unwrap());
                        assert!(shared.tasks.is_closed());

                        // The receive forwards through worker zero's mailbox
                        // and the sleep locks worker zero's timers.
                        let waker = futures::task::noop_waker();
                        let mut cx = TaskContext::from_waker(&waker);

                        let received = match Pin::new(&mut receive).poll(&mut cx) {
                            Poll::Pending => "pending".into(),
                            Poll::Ready(Ok(_)) => "ready".into(),
                            Poll::Ready(Err(error)) => format!("{error:?}"),
                        };

                        let slept = catch_unwind(AssertUnwindSafe(|| sleep.as_mut().poll(&mut cx)));

                        let slept = match slept {
                            Ok(Poll::Pending) => "pending".into(),
                            Ok(Poll::Ready(())) => "ready".into(),
                            Err(panic) => extract_panic_message(&*panic),
                        };

                        *forwarded.lock() = Some((received, slept));
                        Poll::<()>::Pending
                    })
                };

                // Insert the task into the set by hand, so teardown finds it.
                let (task, runnable) =
                    Task::new(future, &shared.tasks, Arc::downgrade(&shared.pool));

                assert!(this.set(task.clone()).is_ok());
                assert!(shared.tasks.insert(task).is_ok());

                // From outside the pool, so the runnable goes to the global
                // queue and worker one starts it while the root holds this
                // worker.
                thread::spawn(move || runnable.spawn()).join().unwrap();
                let other = wait_started(&polled);
                assert_ne!(other, thread::current().id());
            }
        });

        // The poll that outlived teardown found its receive and sleep still
        // pending, and the future dropped on its poller once the poll returned.
        assert_eq!(
            *forwarded.lock(),
            Some(("pending".into(), "pending".into()))
        );

        let poller = polled.lock().expect("the task must have polled");
        assert_eq!(
            *dropped.lock(),
            Some(poller),
            "the future must drop on its poller"
        );

        // The silent peer outlives the runner.
        drop(peer);
    }

    /// Shutdown while worker zero holds a forward it took from its mailbox but
    /// has not applied. A batch of root wakes ahead of the forward completes
    /// the root first. The task that sent the forward is still mid-poll on
    /// another worker, so its receive stays pending until every pool worker has
    /// finished polling.
    #[test]
    fn test_shutdown_retains_a_taken_forward_until_polling_ends() {
        let forwarded = Arc::new(Mutex::new(None::<String>));
        let (socket, peer) = UnixStream::pair().unwrap();
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| {
            let forwarded = forwarded.clone();
            async move {
                // Registered on worker zero by this first poll. The silent peer
                // keeps it pending.
                let mut receive = Operation::register(Request::Recv(RecvRequest {
                    fd: Arc::new(socket.into()),
                    buf: IoBufMut::with_capacity(1),
                    offset: 0,
                    len: 1,
                    exact: true,
                    deadline: None,
                }));

                assert!(futures::poll!(&mut receive).is_pending());

                // The root's waker, which the task wakes from another worker.
                let root = poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;

                // Registered without a handle, so no abort can end the task.
                // Only teardown's clear can, while the poll runs.
                let shared = context.shared.clone();
                let this: Arc<OnceLock<Task>> = Arc::new(OnceLock::new());
                let queued = Arc::new(AtomicBool::new(false));
                let future = {
                    let this = this.clone();
                    let queued = queued.clone();
                    let pool = shared.pool.clone();
                    poll_fn(move |_| {
                        let waker = futures::task::noop_waker();
                        let mut cx = TaskContext::from_waker(&waker);

                        // Queue a full batch of root wakes on worker zero, then
                        // the receive's forward behind them.
                        for _ in 0..BATCH_SIZE {
                            root.wake_by_ref();
                        }

                        assert!(Pin::new(&mut receive).poll(&mut cx).is_pending());
                        queued.store(true, Ordering::Release);

                        // Poll again after worker zero has drained its tasks
                        // while it still holds the forward in its inbox.
                        wait_for_drain(&pool, this.get().unwrap());

                        *forwarded.lock() = Some(match Pin::new(&mut receive).poll(&mut cx) {
                            Poll::Pending => "pending".into(),
                            Poll::Ready(Ok(_)) => "ready".into(),
                            Poll::Ready(Err(error)) => format!("{error:?}"),
                        });

                        Poll::<()>::Pending
                    })
                };

                // Insert the task into the set by hand, so teardown finds it.
                let (task, runnable) =
                    Task::new(future, &shared.tasks, Arc::downgrade(&shared.pool));

                assert!(this.set(task.clone()).is_ok());
                assert!(shared.tasks.insert(task).is_ok());

                // From outside the pool, so worker one starts it while the root
                // holds this worker until every message is queued, and this
                // worker takes the wakes and the forward in one batch.
                thread::spawn(move || runnable.spawn()).join().unwrap();
                let deadline = Instant::now() + TEST_TIMEOUT;
                while !queued.load(Ordering::Acquire) {
                    assert!(Instant::now() < deadline, "the messages must queue");
                    std::hint::spin_loop();
                }

                // Return pending once without waking, so the batch's root wakes
                // poll the root again and it completes before the forward
                // applies.
                let mut yielded = false;
                poll_fn(move |_| {
                    if mem::replace(&mut yielded, true) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
        });

        // The task's last poll found its receive pending, since worker zero
        // retained the forward until polling ended.
        assert_eq!(forwarded.lock().as_deref(), Some("pending"));

        // The silent peer outlives the runner.
        drop(peer);
    }

    /// Teardown clears two idle tasks whose destructors wake each other, so
    /// whichever is cleared first wakes the other while it is still idle, on a
    /// closing worker. The closing worker's wake goes to the closed global
    /// queue, which discards it, so no runnable stays in its run queue.
    #[test]
    fn test_wake_from_a_destructor_during_teardown_leaves_no_runnable() {
        /// Wakes the other task's recorded waker when dropped.
        struct WakeOther(Arc<Mutex<Option<Waker>>>);

        impl Drop for WakeOther {
            fn drop(&mut self) {
                if let Some(waker) = self.0.lock().take() {
                    waker.wake();
                }
            }
        }

        for workers in [1, 2] {
            Runner::new(config().with_worker_threads(NZUsize!(workers))).start(
                |context| async move {
                    // Each task records its waker in its own slot and holds a
                    // guard that wakes the other's.
                    let slots = [(); 2].map(|_| Arc::new(Mutex::new(None::<Waker>)));
                    for (own, other) in [(0, 1), (1, 0)] {
                        let own = slots[own].clone();
                        let guard = WakeOther(slots[other].clone());

                        // Registered without a handle, so no abort wakes it
                        // first.
                        let future = poll_fn(move |cx| {
                            let _ = &guard;
                            *own.lock() = Some(cx.waker().clone());
                            Poll::<()>::Pending
                        });

                        let shared = context.shared.clone();
                        assert!(
                            Task::register(future, &shared.tasks, Arc::downgrade(&shared.pool))
                                .is_ok()
                        );
                    }

                    // Wait until both tasks have polled once and gone idle.
                    while slots.iter().any(|slot| slot.lock().is_none()) {
                        reschedule().await;
                    }
                },
            );
        }
    }

    /// A pool worker that fails during shutdown, after the pool has closed,
    /// still fails the runner.
    #[test]
    fn test_pool_worker_failure_during_shutdown_fails_the_runner() {
        // The failing waker reports the thread it fails on, which must be the
        // worker that registered the receive.
        let kept = KeptPool::default();
        let keeper = kept.clone();
        let (keep, kept_recv) = mpsc::channel();
        let (failed_tx, failed_rx) = mpsc::channel();
        let expected_worker = Arc::new(Mutex::new(None));
        let recorded_worker = expected_worker.clone();

        // Keep the silent receive outside the runner so task cancellation
        // cannot drop it on worker zero. Only the nonzero pool worker's cleanup
        // closes its driver and wakes the failing observer.
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
                keeper.keep(&context);
                let (task, worker_thread) = spawn_elsewhere(&context, async move {
                    let (socket, peer) = UnixStream::pair().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    let mut recv = register_recv(Arc::new(socket.into()));

                    // Poll the receive with a waker that fails its worker when
                    // woken, leaving the receive its only holder.
                    let trigger = waker(Arc::new(CleanupFailure(Mutex::new(Some(failed_tx)))));
                    assert!(
                        Pin::new(&mut recv)
                            .poll(&mut TaskContext::from_waker(&trigger))
                            .is_pending()
                    );

                    drop(trigger);
                    assert!(keep.send((recv, peer)).is_ok());
                });

                *recorded_worker.lock() = Some(worker_thread);
                task.await.unwrap();
            });
        }));

        // The failure in worker one's cleanup failed the runner.
        let panic = result.expect_err("a pool worker failure during shutdown must fail the runner");
        assert!(extract_panic_message(&*panic).contains("injected worker failure"));
        assert_eq!(
            failed_rx.recv_timeout(TEST_TIMEOUT).unwrap(),
            expected_worker.lock().unwrap()
        );

        // Release the receive, then check the pool's idle state.
        drop(kept_recv);
        kept.check();
    }

    /// An unwind between the root and the runner's shutdown still stops the
    /// other pool workers, so worker zero's cleanup does not wait for them
    /// forever.
    #[test]
    fn test_unwind_before_shutdown_stops_the_pool() {
        // The runner runs on a thread of its own, so a hang fails the test at
        // the timeout.
        let (done, finished) = mpsc::channel();
        let kept = KeptPool::default();
        let keeper = kept.clone();
        thread::spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| {
                    keeper.keep(&context);

                    // Unwind once the root has returned, before the runner
                    // aborts the tasks and cleans up worker zero.
                    BEFORE_ABORT.with(|slot| {
                        *slot.borrow_mut() =
                            Some(Box::new(|| panic!("injected unwind before the abort")));
                    });

                    async {}
                })
            }));

            let _ = done.send(result.map_err(|panic| extract_panic_message(&*panic)));
        });

        // The runner failed with the injected unwind rather than hanging, and
        // the pool's idle state is clean.
        let result = finished
            .recv_timeout(TEST_TIMEOUT)
            .expect("worker zero must stop the pool workers it waits for");

        assert!(
            result
                .unwrap_err()
                .contains("injected unwind before the abort")
        );

        kept.check();
    }

    /// A worker that unwinds while published as idle, here from a hook just
    /// before it waits, withdraws its idle bit on the way out, so the runner
    /// fails with that panic and the pool's idle state is clean.
    #[test]
    fn test_unwind_while_published_restores_the_idle_state() {
        let kept = KeptPool::default();
        let keeper = kept.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
                keeper.keep(&context);
                let pool = context.shared.pool.clone();

                // Worker one's first park must have waited, or the push below
                // could claim it before the hook and strand the task.
                spin_until(|| is_waiting(&pool, 1), "worker one must park");
                on_next_park(&pool, 1, ParkPoint::BeforeWait, || {
                    panic!("injected unwind while published")
                });

                // Waking worker one sends it through its loop to that park, and
                // its failure then interrupts the root.
                let _ = spawn_elsewhere(&context, async {});
                pending::<()>().await;
            });
        }));

        // The unwind failed the runner, and the pool's idle state is clean.
        let panic = result.expect_err("a pool worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("injected unwind while published"));
        kept.check();
    }

    /// A pool worker that fails while the pool is open, with a runnable still
    /// in its run queue, interrupts the root, and shutdown discards that
    /// runnable once the pool has closed.
    #[test]
    fn test_failed_pool_worker_with_queued_runnables_shuts_down() {
        for catch in [false, true] {
            let kept = KeptPool::default();
            let keeper = kept.clone();
            let result = catch_unwind(AssertUnwindSafe(|| {
                let cfg = config()
                    .with_worker_threads(NZUsize!(2))
                    .with_catch_panics(catch);

                Runner::new(cfg).start(|context| async move {
                    keeper.keep(&context);

                    // The faulty task runs on another worker and arms its
                    // failing timer there.
                    let armed = Arc::new(AtomicBool::new(false));
                    let (handle, _) = spawn_elsewhere(&context, {
                        let context = context.child("faulty");
                        let armed = armed.clone();
                        async move {
                            // Task A goes idle, leaving its waker. The root
                            // holds worker zero until the timer below is
                            // registered, so only this worker polls A, and A's
                            // poll has returned once this task sees its waker.
                            let trigger = Arc::new(WakeThenPanic(Mutex::new(None)));
                            let a = context.child("a").spawn({
                                let trigger = trigger.clone();
                                move |_| {
                                    poll_fn(move |cx| {
                                        *trigger.0.lock() = Some(cx.waker().clone());
                                        Poll::<()>::Pending
                                    })
                                }
                            });

                            let deadline = Instant::now() + TEST_TIMEOUT;
                            while trigger.0.lock().is_none() {
                                assert!(Instant::now() < deadline, "task A must be polled");
                                reschedule().await;
                            }

                            // The timer's callback wakes A into the run queue
                            // of the worker holding the timer, then fails that
                            // worker.
                            let sleep = context.sleep(Duration::from_millis(20));
                            let mut sleep = pin!(sleep);
                            let waker = waker(trigger);
                            assert!(
                                sleep
                                    .as_mut()
                                    .poll(&mut TaskContext::from_waker(&waker))
                                    .is_pending()
                            );

                            armed.store(true, Ordering::SeqCst);
                            let _ = a.await;
                        }
                    });

                    // Hold worker zero until the timer is registered, then wait
                    // for the failure to interrupt the root.
                    spin_until(
                        || armed.load(Ordering::SeqCst),
                        "the faulty task must register its timer",
                    );

                    let _ = handle.await;
                    pending::<()>().await;
                });
            }));

            // The callback's failure failed the runner, and shutdown discarded
            // A's queued runnable without leaking its task cell.
            let panic = result.expect_err("a pool worker failure must fail the runner");
            assert!(
                extract_panic_message(&*panic).contains("injected pool worker callback failure")
            );

            assert!(Local::current().is_none());
            kept.check();
        }
    }

    /// Every runnable is accounted for once when a full run queue overflows
    /// while a thief steals from it and the pool closes. Every future is
    /// dropped once, and every task cell is freed.
    ///
    /// All three workers are busy while one wakes one more idle task than its
    /// run queue holds into that run queue, so the last push overflows. Before
    /// the batch reaches the global queue, another worker steals from the half
    /// the run queue kept and polls what it took, and the pool closes, so the
    /// global queue refuses the batch and its runnables are discarded.
    #[test]
    fn test_overflow_racing_a_thief_and_shutdown_accounts_for_every_runnable() {
        /// One more task than a run queue holds, so waking them all overflows
        /// it.
        const TASKS: usize = CAPACITY + 1;

        // Count drops, first polls, and completed waits, and keep the pool and
        // the watcher thread past the runner.
        let drops = Arc::new(AtomicUsize::new(0));
        let polled = Arc::new(AtomicUsize::new(0));
        let ran = Arc::new(AtomicUsize::new(0));
        let retained = Arc::new(Mutex::new(None));
        let watcher = Arc::new(Mutex::new(None));
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| {
            let drops = drops.clone();
            let polled = polled.clone();
            let ran = ran.clone();
            let retained = retained.clone();
            let watcher = watcher.clone();
            async move {
                let pool = context.shared.pool.clone();
                *retained.lock() = Some(pool.clone());

                // Each task counts its first poll, then waits on its channel.
                let mut senders = Vec::new();
                for _ in 0..TASKS {
                    let (sender, receiver) = oneshot::channel::<()>();
                    senders.push(sender);
                    let guard = DropCount(drops.clone());
                    let polled = polled.clone();
                    let ran = ran.clone();
                    context.child("queued").spawn(move |_| async move {
                        let _guard = guard;
                        polled.fetch_add(1, Ordering::SeqCst);
                        if receiver.await.is_ok() {
                            ran.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                }

                // Once every task has been polled and then every worker waits,
                // every task is idle and none has a runnable left, and a worker
                // seen waiting afterwards has finished its poll. The root then
                // holds worker zero until the overflow releases it, a spinning
                // task holds worker one, and the driver runs on worker two.
                let (go, idle) = oneshot::channel::<()>();
                let spinning = Arc::new(AtomicBool::new(false));
                let release_root = Arc::new(AtomicBool::new(false));
                *watcher.lock() = Some(thread::spawn({
                    let spinning = spinning.clone();
                    let release_root = release_root.clone();
                    let ran = ran.clone();
                    let spinner = context.child("spinner");
                    let driver = context.child("driver");
                    move || {
                        spin_until(
                            || polled.load(Ordering::SeqCst) == TASKS,
                            "every task must be polled",
                        );

                        wait_until_every_worker_waits(&pool);
                        go.send(()).unwrap();
                        spin_until(|| spinning.load(Ordering::SeqCst), "the root must resume");

                        // The spinning task holds worker one until the overflow
                        // releases it.
                        let release_spinner = Arc::new(AtomicBool::new(false));
                        let spinner_started = Arc::new(AtomicBool::new(false));
                        spinner.spawn({
                            let release_spinner = release_spinner.clone();
                            let spinner_started = spinner_started.clone();
                            move |_| async move {
                                spinner_started.store(true, Ordering::SeqCst);
                                while !release_spinner.load(Ordering::SeqCst) {
                                    std::hint::spin_loop();
                                }
                            }
                        });

                        spin_until(
                            || spinner_started.load(Ordering::SeqCst),
                            "the spinning task must start",
                        );

                        // The overflow lets the spinning worker steal from the
                        // kept half and poll what it took, then lets the pool
                        // close before the batch reaches the global queue.
                        on_next_overflow(&pool, {
                            let pool = pool.clone();
                            move || {
                                release_spinner.store(true, Ordering::SeqCst);
                                spin_until(
                                    || ran.load(Ordering::SeqCst) >= 1,
                                    "a thief must poll the kept half",
                                );

                                release_root.store(true, Ordering::SeqCst);
                                spin_until(|| pool.is_closed(), "the pool must close");
                            }
                        });

                        // The driver wakes every task into worker two's run
                        // queue, one more than it holds.
                        driver.spawn(move |_| async move {
                            for sender in senders {
                                let _ = sender.send(());
                            }
                        });
                    }
                }));

                // Resume once every task is idle, then hold worker zero until
                // the overflow releases the root.
                idle.await.unwrap();
                spinning.store(true, Ordering::SeqCst);
                spin_until(
                    || release_root.load(Ordering::SeqCst),
                    "the overflow must release the root",
                );
            }
        });

        // Every future dropped once, and a thief polled a task it stole.
        watcher.lock().take().unwrap().join().unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), TASKS);
        assert!(ran.load(Ordering::SeqCst) >= 1);

        // Every task cell was freed, so no runnable leaked in a run queue or a
        // batch, and dropping the pool checks its idle state.
        check_pool(retained.lock().take().unwrap());
    }

    /// A parked worker steals tasks queued behind a long poll. The push that
    /// leaves two queued wakes it, and it takes half each time it runs dry, so
    /// every task but the last runs elsewhere while the poll lasts. Waking
    /// exactly two tasks checks the kick's threshold. The worker's look leaves
    /// the lone last one, which a wake queued, and parks, so it waits for its
    /// owner, which runs it once the poll returns.
    #[test]
    fn test_tasks_queued_behind_a_long_poll_wake_a_parked_worker_to_steal() {
        for woken in [2, 8] {
            Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
                let root = thread::current().id();
                let pool = context.shared.pool.clone();

                // Each task counts whether it ran away from the root's worker
                // once woken.
                let elsewhere = Arc::new(AtomicUsize::new(0));
                let mut senders = Vec::new();
                let mut tasks = Vec::new();
                for _ in 0..woken {
                    let (sender, receiver) = oneshot::channel::<()>();
                    senders.push(sender);
                    let elsewhere = elsewhere.clone();
                    tasks.push(context.child("queued").spawn(move |_| async move {
                        receiver.await.unwrap();
                        if thread::current().id() != root {
                            elsewhere.fetch_add(1, Ordering::SeqCst);
                        }
                    }));
                }

                // Once both workers wait, every task's first poll has returned,
                // so each is idle and worker one is parked.
                every_worker_waits(&pool).await;

                // Wake every task into this worker's run queue, then stay in
                // the root's poll, as a long poll would.
                for sender in senders {
                    sender.send(()).unwrap();
                }

                spin_until(
                    || elsewhere.load(Ordering::SeqCst) >= woken - 1,
                    "tasks queued behind the long poll must be stolen",
                );

                for task in tasks {
                    task.await.unwrap();
                }
            });
        }
    }

    /// A spawner's burst runs in parallel with it, its first child included.
    ///
    /// Worker one waits for the burst to be queued. It can then start every
    /// child while the spawner stays in its poll, including the first child
    /// exported along with the second.
    #[test]
    fn test_spawn_burst_children_are_stealable_at_once() {
        /// Tasks the spawner spawns in one poll.
        const CHILDREN: usize = 8;
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;

            // Worker one, woken by the burst's first global push, searches only
            // after this hook.
            let queued = Arc::new(AtomicBool::new(false));
            on_next_park(&pool, 1, ParkPoint::AfterMessages, {
                let queued = queued.clone();
                move || spin_until(|| queued.load(Ordering::SeqCst), "the burst must be queued")
            });

            let started = Arc::new(Mutex::new(Vec::new()));
            let spawner = context.child("spawner").spawn({
                let started = started.clone();
                move |context| async move {
                    let children: Vec<_> = (0..CHILDREN)
                        .map(|_| {
                            let started = started.clone();
                            context.child("child").spawn(move |_| async move {
                                started.lock().push(thread::current().id());
                            })
                        })
                        .collect();
                    queued.store(true, Ordering::SeqCst);
                    spin_until(
                        || started.lock().len() == CHILDREN,
                        "every child of the burst must start",
                    );
                    (thread::current().id(), children)
                }
            });

            let (spawner_on, children) = spawner.await.unwrap();

            for child in children {
                child.await.unwrap();
            }

            assert!(
                started.lock().iter().all(|&on| on != spawner_on),
                "a child ran on its spawner's worker during the spawner's poll"
            );
        });
    }

    /// Takes return the two runnables of a pair one at a time, so the second
    /// runs while the first, polled elsewhere, waits for it.
    ///
    /// The root spawns two children with worker one parked, which pushes them
    /// into the empty global queue as a pair. Whichever worker takes a child
    /// polls it alone, with nothing more of the pair in its run queue. The
    /// first child spins until the second has run, and the root's worker is
    /// free to run the second meanwhile. A take of an even share, both of two
    /// runnables between two workers, would leave the second behind the first,
    /// unmarked, where no other worker could take it.
    #[test]
    fn test_second_of_exported_pair_runs_while_first_waits() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;
            let first_started = Arc::new(AtomicBool::new(false));
            let second_ran = Arc::new(AtomicBool::new(false));
            let first = context.child("first").spawn({
                let first_started = first_started.clone();
                let second_ran = second_ran.clone();
                move |_| async move {
                    first_started.store(true, Ordering::SeqCst);
                    let end = Instant::now() + Duration::from_secs(1);
                    while !second_ran.load(Ordering::SeqCst) && Instant::now() < end {
                        std::hint::spin_loop();
                    }

                    second_ran.load(Ordering::SeqCst)
                }
            });
            let second = context.child("second").spawn({
                let second_ran = second_ran.clone();
                move |_| async move {
                    second_ran.store(true, Ordering::SeqCst);
                }
            });
            spin_until(
                || first_started.load(Ordering::SeqCst) || second_ran.load(Ordering::SeqCst),
                "a worker must start a child",
            );

            second.await.unwrap();
            assert!(
                first.await.unwrap(),
                "the second child waited behind the first while a worker was free"
            );
        });
    }

    /// A pair of spawns wakes two parked workers, so its children start even
    /// while the first worker its push claims cannot run.
    ///
    /// A spawn from outside the pool wakes worker one, which runs that task and
    /// is then held, published idle, just before it waits. The root spawns two
    /// children and stays in its poll. The pair's push claims worker one first,
    /// which keeps the count the claim brings until it is released, so no
    /// return of a count can hand the search on. Only the push's own wake of
    /// worker two can start the children.
    #[test]
    fn test_pair_wakes_a_second_worker_for_its_children() {
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;
            let held = Arc::new(AtomicBool::new(false));
            let released = Arc::new(AtomicBool::new(false));
            on_next_park(&pool, 1, ParkPoint::BeforeWait, {
                let (held, released) = (held.clone(), released.clone());
                move || {
                    held.store(true, Ordering::SeqCst);
                    let _ = wait_for(&released);
                }
            });
            let spawner = context.child("trigger");
            let trigger = thread::spawn(move || spawner.spawn(|_| async {}))
                .join()
                .unwrap();
            spin_until(
                || held.load(Ordering::SeqCst),
                "worker one must reach its wait",
            );
            spin_until(
                || is_waiting(&pool, 2) && pool.idle().search_count() == 0,
                "worker two must wait",
            );

            let root = thread::current().id();
            let started = Arc::new(AtomicUsize::new(0));
            let children: Vec<_> = (0..2)
                .map(|_| {
                    let started = started.clone();
                    context.child("child").spawn(move |_| async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        thread::current().id()
                    })
                })
                .collect();
            spin_until(
                || started.load(Ordering::SeqCst) == 2,
                "the pair's second wake must start the children",
            );
            released.store(true, Ordering::SeqCst);

            for child in children {
                assert_ne!(child.await.unwrap(), root);
            }
            trigger.await.unwrap();
        });
    }

    /// Pairs of spawns repeated on every worker leave a bounded backlog.
    ///
    /// Each worker polls a producer that spawns a pair and yields every round,
    /// so it always has a runnable of its own and takes pairs from the global
    /// queue only at its interval. A take's share grows with the queue, so the
    /// takes keep up. Takes of one runnable at a time would leave a backlog
    /// that grows with the rounds.
    #[test]
    fn test_repeated_pairs_leave_a_bounded_backlog() {
        /// Workers, each polling one producer.
        const WORKERS: usize = 3;
        /// Rounds after which the producers stop to count the backlog.
        const CHECKS: [usize; 3] = [256, 512, 1024];

        /// Spawn a pair per round and return the backlog at each check.
        async fn producer(
            context: Context,
            barrier: Arc<Barrier>,
            finished: Arc<AtomicUsize>,
        ) -> Vec<usize> {
            let mut children = Vec::new();
            let mut pending = Vec::new();

            // Hold this worker until every other one polls a producer.
            barrier.wait();

            for round in 1..=CHECKS[2] {
                for _ in 0..2 {
                    let finished = finished.clone();
                    children.push(context.child("trivial").spawn(move |_| async move {
                        finished.fetch_add(1, Ordering::SeqCst);
                    }));
                }
                reschedule().await;

                // No child runs while every worker waits at the barriers.
                if CHECKS.contains(&round) {
                    barrier.wait();
                    pending.push(2 * WORKERS * round - finished.load(Ordering::SeqCst));
                    barrier.wait();
                }
            }

            for child in children {
                child.await.unwrap();
            }
            pending
        }

        let config = config().with_worker_threads(NZUsize!(WORKERS));
        let pending = Runner::new(config).start(|context| async move {
            let barrier = Arc::new(Barrier::new(WORKERS));
            let finished = Arc::new(AtomicUsize::new(0));
            every_worker_waits(&context.shared.pool).await;

            // Each peer's producer blocks its worker at the first barrier, so
            // the next starts on another worker and the last on this one.
            let peers: Vec<_> = (1..WORKERS)
                .map(|_| {
                    let peer = context.child("peer");
                    spawn_elsewhere(&context, producer(peer, barrier.clone(), finished.clone())).0
                })
                .collect();
            let here = context
                .child("here")
                .spawn(move |context| producer(context, barrier, finished));

            let pending = here.await.unwrap();
            for peer in peers {
                assert_eq!(peer.await.unwrap(), pending);
            }
            pending
        });

        // The takes keep up, so four times the rounds leave about as much.
        assert!(
            pending[2] <= pending[0] + 256,
            "the backlog grew with the rounds: {pending:?}"
        );
    }

    /// A poll's lone spawn moves to a worker that looks for work while the poll
    /// runs.
    ///
    /// A spawn from outside the pool wakes worker one, which runs that task,
    /// searches, and stops before it publishes itself idle until the root has
    /// spawned. The root spawns one child and stays in its poll, so the child
    /// stays queued alone, marked, on worker zero, and worker one's look before
    /// it parks steals it.
    #[test]
    fn test_searching_peer_steals_lone_spawn_while_its_parent_polls() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;
            let searching = Arc::new(AtomicBool::new(false));
            let spawned = Arc::new(AtomicBool::new(false));
            on_next_park(&pool, 1, ParkPoint::BeforeIdle, {
                let (searching, spawned) = (searching.clone(), spawned.clone());
                move || {
                    searching.store(true, Ordering::Release);
                    spin_until(|| spawned.load(Ordering::Acquire), "the root must spawn");
                }
            });

            let spawner = context.child("trigger");
            let trigger = thread::spawn(move || spawner.spawn(|_| async {}))
                .join()
                .unwrap();
            spin_until(
                || searching.load(Ordering::Acquire),
                "worker one must search",
            );
            let parent = thread::current().id();
            let polled = Arc::new(AtomicBool::new(false));
            let child = context.child("lone").spawn({
                let polled = polled.clone();
                move |_| async move {
                    polled.store(true, Ordering::Release);
                    thread::current().id()
                }
            });
            assert!(!pool.has_global());
            spawned.store(true, Ordering::Release);
            spin_until(
                || polled.load(Ordering::Acquire),
                "worker one must steal the lone spawn",
            );
            assert_ne!(child.await.unwrap(), parent);
            trigger.await.unwrap();
        });
    }

    /// A poll's lone spawn stays queued alone and marked on its spawner's
    /// worker and wakes no parked worker, so it waits for a search or for its
    /// spawner's poll to return.
    #[test]
    fn test_lone_spawn_waits_for_its_poll_to_return_with_a_parked_peer() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;
            let notified = notifications(&pool.mailbox(1).unparker);
            let child = context.child("lone").spawn(|_| async {});

            // Worker one would find the child stealable if it looked, but
            // nothing wakes it, so it stays published, and nothing went global.
            assert!(pool.has_stealable(1));
            assert!(!pool.has_global());
            assert!(pool.idle().is_idle(1));
            assert_eq!(pool.idle().search_count(), 0);
            assert_eq!(notifications(&pool.mailbox(1).unparker), notified);

            child.await.unwrap();
        });
    }

    /// A task stolen alone runs before another steal can take it, since only a
    /// spawn marks a lone runnable claimable and a steal marks nothing it
    /// moves.
    ///
    /// Worker one steals the only task, a lone spawn, and holds it after
    /// returning its search count until worker zero has searched and looked
    /// before its wait or has run the task. The task must run on worker one.
    #[test]
    fn test_stolen_task_is_polled_before_another_steal() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;
            let thief = Arc::new(Mutex::new(None));
            let ran_on = Arc::new(Mutex::new(None));
            let looked = Arc::new(AtomicBool::new(false));
            on_next_park(&pool, 1, ParkPoint::Took, {
                let (thief, ran_on, looked) = (thief.clone(), ran_on.clone(), looked.clone());
                move || {
                    *thief.lock() = Some(thread::current().id());
                    spin_until(
                        || looked.load(Ordering::SeqCst) || ran_on.lock().is_some(),
                        "worker zero must look for work",
                    );
                }
            });

            on_next_park(&pool, 0, ParkPoint::BeforeWait, {
                let looked = looked.clone();
                move || looked.store(true, Ordering::SeqCst)
            });

            let task = context.spawn({
                let ran_on = ran_on.clone();
                move |_| async move {
                    *ran_on.lock() = Some(thread::current().id());
                }
            });

            // A lone spawn wakes no worker, so notify worker one, which steals
            // it while this root spins. No push or wake follows.
            pool.mailbox(1).unparker.unpark();
            spin_until(|| thief.lock().is_some(), "worker one must steal");
            task.await.unwrap();
            assert_eq!(
                *ran_on.lock(),
                *thief.lock(),
                "worker zero stole the task back before its first poll"
            );
        });
    }

    /// The runnables a steal moves keep their order in the thief's run queue,
    /// so the oldest runs first. The root wakes four idle tasks on worker zero,
    /// and worker one, woken by that backlog, waits until all four are queued,
    /// then steals the two oldest. The second wakes itself until the first has
    /// run, so polling it first would let it hold the first back.
    #[test]
    fn test_stolen_runnables_are_polled_oldest_first() {
        /// Polls after which the second task stops waiting for the first,
        /// within one batch.
        const LIMIT: usize = 16;
        const _: () = assert!(LIMIT < BATCH_SIZE);

        let early =
            Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
                let pool = context.shared.pool.clone();
                let wakers = Arc::new(Mutex::new([None, None, None, None]));
                let ran = Arc::new(AtomicBool::new(false));
                let early = Arc::new(AtomicUsize::new(0));

                // Each task records its waker on its first poll. Then the first
                // completes and the second waits for it.
                let tasks: Vec<Handle<()>> = (0..4)
                    .map(|index| {
                        let wakers = wakers.clone();
                        let ran = ran.clone();
                        let early = early.clone();
                        let mut polls = 0;
                        context.child("task").spawn(move |_| {
                            poll_fn(move |cx| {
                                polls += 1;
                                if polls == 1 {
                                    wakers.lock()[index] = Some(cx.waker().clone());
                                    return Poll::Pending;
                                }
                                if index != 1 || ran.load(Ordering::SeqCst) {
                                    if index == 0 {
                                        ran.store(true, Ordering::SeqCst);
                                    }
                                    return Poll::Ready(());
                                }
                                if early.fetch_add(1, Ordering::SeqCst) + 1 == LIMIT {
                                    return Poll::Ready(());
                                }
                                cx.waker().wake_by_ref();
                                Poll::Pending
                            })
                        })
                    })
                    .collect();
                every_worker_waits(&pool).await;

                // Worker one, woken by the second wake's backlog, waits until
                // the fourth is queued as well.
                let queued = Arc::new(AtomicBool::new(false));
                on_next_park(&pool, 1, ParkPoint::AfterMessages, {
                    let queued = queued.clone();
                    move || {
                        spin_until(
                            || queued.load(Ordering::SeqCst),
                            "the root must queue four tasks",
                        );
                    }
                });
                let wakers: Vec<Waker> = wakers
                    .lock()
                    .iter_mut()
                    .map(|waker| waker.take().expect("every task must be polled once"))
                    .collect();
                for waker in wakers {
                    waker.wake();
                }
                queued.store(true, Ordering::SeqCst);

                // Worker zero spins in this root until the first task ran, so
                // only worker one can poll the first two.
                spin_until(
                    || ran.load(Ordering::SeqCst),
                    "worker one must run the first task",
                );
                for task in tasks {
                    task.await.unwrap();
                }
                early.load(Ordering::SeqCst)
            });
        assert_eq!(
            early, 0,
            "the second task was polled {early} times before the first"
        );
    }

    /// A worker a wake claimed returns the count it inherited before it polls a
    /// task, so a kick from inside that poll reaches a parked worker. A foreign
    /// spawn claims worker one. Its task wakes two idle tasks into worker one's
    /// run queue and blocks until another worker has run one, while the root
    /// holds worker zero.
    #[test]
    fn test_task_poll_returns_an_inherited_count() {
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
            // Two idle tasks for worker one to wake.
            let pool = context.shared.pool.clone();
            let woken = Recorded::spawn(&context, 2);

            // Once every worker waits, both tasks are idle.
            every_worker_waits(&pool).await;

            // The foreign spawn claims the lowest parked worker, worker one. It
            // polls the task holding the count its wake took, unless it
            // returned the count first.
            let (_, other) = spawn_elsewhere(&context, {
                let wakers = woken.wakers.clone();
                let ran = woken.ran.clone();
                async move {
                    for waker in mem::take(&mut *wakers.lock()) {
                        waker.wake();
                    }

                    spin_until(
                        || ran.load(Ordering::SeqCst) != 0,
                        "a parked worker must take the backlog behind the poll",
                    );
                }
            });

            assert_ne!(other, thread::current().id());

            // The root holds this worker until a task has run.
            spin_until(|| woken.ran() != 0, "a task must run");
            for task in woken.tasks {
                task.await.unwrap();
            }
        });
    }

    /// A worker whose last look after publishing finds a backlog that another
    /// run queue gained meanwhile, while no worker holds a count, takes a count
    /// and searches. When that search finds the backlog gone, the worker
    /// publishes itself again and does not wait unpublished with a count held.
    ///
    /// Worker one holds the count of its failed search before publishing until
    /// the root has woken both tasks into its run queue, then lets the root's
    /// worker drain that backlog before the last look's search.
    #[test]
    fn test_failed_search_after_the_last_look_publishes_again() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            let backlog = Recorded::spawn(&context, 2);

            // Once every worker waits, both tasks are idle and worker one is
            // parked.
            every_worker_waits(&pool).await;

            // Worker one, holding the count of a search that found nothing,
            // waits before it publishes until the root's run queue holds a
            // stealable backlog. Once its last look has taken a count to
            // search, it lets the root's worker drain that backlog before the
            // search.
            let searching = Arc::new(AtomicBool::new(false));
            let drain = Arc::new(AtomicBool::new(false));
            let checked = Arc::new(AtomicBool::new(false));
            let woke = Arc::new(AtomicBool::new(false));
            on_next_park(&pool, 1, ParkPoint::BeforeIdle, {
                let pool = pool.clone();
                let searching = searching.clone();
                let drain = drain.clone();
                let woke = woke.clone();
                let ran = backlog.ran.clone();
                move || {
                    assert_eq!(
                        pool.idle().search_count(),
                        1,
                        "a failed search must keep its count"
                    );

                    on_wake_point(WakePoint::BeforeParkSearch, move || {
                        drain.store(true, Ordering::SeqCst);
                        spin_until(
                            || ran.load(Ordering::SeqCst) == 2,
                            "the root's worker must drain its run queue",
                        );
                    });

                    searching.store(true, Ordering::SeqCst);
                    spin_until(
                        || woke.load(Ordering::SeqCst) && pool.queue(0).is_stealable(),
                        "the root must queue a stealable backlog",
                    );
                }
            });

            // Worker one then waits published and without a count.
            on_next_park(&pool, 1, ParkPoint::BeforeWait, {
                let pool = pool.clone();
                let checked = checked.clone();
                move || {
                    assert!(pool.idle().is_idle(1), "worker one must wait published");
                    assert_eq!(
                        pool.idle().search_count(),
                        0,
                        "worker one must wait without a count"
                    );

                    checked.store(true, Ordering::SeqCst);
                }
            });

            // A foreign spawn claims worker one, the lowest parked worker. It
            // runs the task and then searches on its way back to park.
            let (_, other) = spawn_elsewhere(&context, async {});
            assert_ne!(other, thread::current().id());
            spin_until(
                || searching.load(Ordering::SeqCst),
                "worker one must search",
            );

            // Wake both tasks into this worker's run queue. The kick finds the
            // count held. Once worker one has taken a count to search, this
            // worker polls both tasks, so the search finds nothing.
            backlog.wake();
            woke.store(true, Ordering::SeqCst);
            spin_until(
                || drain.load(Ordering::SeqCst),
                "worker one must take a count to search",
            );

            reschedule().await;
            assert_eq!(backlog.ran(), 2);

            // The failed search left worker one published and without a count.
            spin_until(
                || checked.load(Ordering::SeqCst),
                "worker one must park again",
            );

            for task in backlog.tasks {
                task.await.unwrap();
            }
        });
    }

    /// A storm of sleeps due at once, each owned by a task of its own, beside a
    /// task that requeues itself, with short polls and with polls that outlast
    /// the backlog slice. An expiry pass fires no more sleeps than the run
    /// queue has room for, so the storm never overflows the queue, which would
    /// move its newest runnables, the requeued task among them, behind the
    /// storm in the global queue. The requeued task keeps its turn, so no more
    /// sleepers than the queue holds complete between two of its polls.
    #[test]
    fn test_expiry_storm_keeps_a_requeued_task_in_the_run_queue() {
        /// Sleeping tasks, sixteen budgets' worth.
        const SLEEPERS: usize = 16 * BUDGET as usize;

        for work in [Duration::ZERO, 2 * BACKLOG_SLICE] {
            Runner::new(config()).start(move |context| async move {
                // Spawning the sleepers overflows the run queue.
                let mut sleepers = Recorded::spawn(&context, SLEEPERS);

                // The spinner records the most sleepers that completed between
                // two of its polls.
                let completed = sleepers.ran.clone();
                let spinner = LongPoller::spawn_until(
                    &context,
                    work,
                    (0usize, 0usize),
                    move |(seen, most)| {
                        let now = completed.load(Ordering::SeqCst);
                        *most = (*most).max(now - *seen);
                        *seen = now;
                        false
                    },
                );

                // Wait until every sleeper has polled once and recorded its
                // waker before watching for overflow and inserting the due
                // timers.
                let deadline = Instant::now() + TEST_TIMEOUT;
                while sleepers.wakers.lock().len() < SLEEPERS {
                    assert!(Instant::now() < deadline, "every sleeper must poll once");
                    reschedule().await;
                }

                let overflowed = Arc::new(AtomicBool::new(false));
                on_next_overflow(&context.shared.pool, {
                    let overflowed = overflowed.clone();
                    move || overflowed.store(true, Ordering::Relaxed)
                });

                // Make every sleeper's timer due at once on this worker.
                let wakers = mem::take(&mut *sleepers.wakers.lock());
                {
                    let local = Local::current().unwrap();
                    let mut local = local.borrow_mut();
                    let timers = local.timers_mut();
                    for waker in wakers {
                        timers.insert_due(waker);
                    }
                }

                for sleeper in mem::take(&mut sleepers.tasks) {
                    sleeper.await.unwrap();
                }

                // Every sleeper ran, the requeued task waited for at most a run
                // queue of them, and the queue never overflowed.
                let (_, most) = spinner.stop().await;
                assert_eq!(sleepers.ran(), SLEEPERS);
                assert!(
                    most <= CAPACITY,
                    "the requeued task waited for {most} sleepers with polls of {work:?}"
                );

                assert!(
                    !overflowed.load(Ordering::Relaxed),
                    "the storm overflowed the run queue with polls of {work:?}"
                );
            });
        }
    }

    /// A due sleep fires while the run queue stays full of tasks that requeue
    /// themselves, since every expiry pass fires at least one sleep.
    #[test]
    fn test_due_sleep_fires_beside_a_full_run_queue() {
        Runner::new(config()).start(|context| async move {
            // The sleep registers in the sleeper's first poll, before the run
            // queue fills.
            let stop = Arc::new(AtomicBool::new(false));
            let registered = Arc::new(AtomicBool::new(false));
            let sleeper = context.child("sleeper").spawn({
                let stop = stop.clone();
                let registered = registered.clone();
                move |context| async move {
                    registered.store(true, Ordering::Relaxed);
                    context.sleep(Duration::from_millis(20)).await;
                    stop.store(true, Ordering::Relaxed);
                }
            });

            while !registered.load(Ordering::Relaxed) {
                reschedule().await;
            }

            // Tasks that requeue themselves fill the run queue exactly, so
            // every service pass finds it without room.
            let spinners: Vec<_> = (0..CAPACITY)
                .map(|_| {
                    let stop = stop.clone();
                    context.child("spinner").spawn(move |_| async move {
                        while !stop.load(Ordering::Relaxed) {
                            reschedule().await;
                        }
                    })
                })
                .collect();

            // A watchdog thread raises an alarm if the sleep starves, so the
            // test fails rather than hangs. It waits on a channel, not on a
            // timer.
            let (finished, done) = mpsc::channel::<()>();
            let (alarm, alarmed) = oneshot::channel::<()>();
            let watchdog = thread::spawn(move || {
                if done.recv_timeout(Duration::from_secs(5)).is_err() {
                    let _ = alarm.send(());
                }
            });

            select! {
                result = sleeper => result.unwrap(),
                _ = alarmed => {
                    stop.store(true, Ordering::Relaxed);
                    panic!("a full run queue starved a due sleep");
                },
            }

            // The sleep fired, so stop the watchdog and let the spinners end.
            finished.send(()).unwrap();
            watchdog.join().unwrap();

            for spinner in spinners {
                spinner.await.unwrap();
            }
        });
    }

    /// A batch paced to one poll does not end on a full run queue, whose next
    /// expiry pass would fire a sleep into it.
    ///
    /// A task whose every poll takes [`BATCH_TIME`] paces the only worker's
    /// batches to one poll. A pass then fires as many due sleeps as the run
    /// queue has room for, which leaves the task ahead of the sleepers in a
    /// full queue. Its next poll requeues it, so the queue is full again. A
    /// pass right after that poll would fire one more sleep, whose wake would
    /// overflow the queue and move its newest half, the requeued task among it,
    /// behind the storm in the global queue.
    #[test]
    fn test_one_poll_batches_keep_a_requeued_task_in_the_run_queue() {
        /// Sleeping tasks, more than the run queue holds beside the requeued
        /// task, so sleeps stay due once it is full.
        const SLEEPERS: usize = 2 * CAPACITY;

        Runner::new(config()).start(|context| async move {
            let mut sleepers = Recorded::spawn(&context, SLEEPERS);
            let deadline = Instant::now() + TEST_TIMEOUT;
            while sleepers.wakers.lock().len() < SLEEPERS {
                assert!(Instant::now() < deadline, "every sleeper must poll once");
                reschedule().await;
            }

            // The spinner reports once three of its polls in a row each began a
            // turn, so its batches are paced to one poll, and records the most
            // sleepers that completed between two of its polls.
            let paced = Arc::new(AtomicBool::new(false));
            let completed = sleepers.ran.clone();
            let spinner = LongPoller::spawn_until(
                &context,
                BATCH_TIME,
                (Runs::default(), 0usize, 0usize, 0usize),
                {
                    let paced = paced.clone();
                    move |(runs, singles, seen, most)| {
                        let (_, run) = runs.count();
                        *singles = if run == 1 { *singles + 1 } else { 0 };
                        if *singles > 2 {
                            paced.store(true, Ordering::Relaxed);
                        }

                        let now = completed.load(Ordering::SeqCst);
                        *most = (now - *seen).max(*most);
                        *seen = now;
                        false
                    }
                },
            );

            let deadline = Instant::now() + TEST_TIMEOUT;
            while !paced.load(Ordering::Relaxed) {
                assert!(Instant::now() < deadline, "the batches must be paced");
                reschedule().await;
            }

            let overflowed = Arc::new(AtomicBool::new(false));
            on_next_overflow(&context.shared.pool, {
                let overflowed = overflowed.clone();
                move || overflowed.store(true, Ordering::Relaxed)
            });

            // Make every sleeper's timer due at once on this worker.
            let wakers = mem::take(&mut *sleepers.wakers.lock());
            {
                let local = Local::current().unwrap();
                let mut local = local.borrow_mut();
                let timers = local.timers_mut();
                for waker in wakers {
                    timers.insert_due(waker);
                }
            }

            for sleeper in mem::take(&mut sleepers.tasks) {
                sleeper.await.unwrap();
            }

            // The queue never overflowed, so the requeued task waited for at
            // most a run queue of sleepers.
            let (_, _, _, most) = spinner.stop().await;
            assert!(
                !overflowed.load(Ordering::Relaxed),
                "a one-poll batch overflowed the run queue"
            );
            assert!(
                most <= CAPACITY,
                "the requeued task waited for {most} sleepers"
            );
        });
    }

    /// Service stays bounded while every task requeues itself in a full run
    /// queue, which never gains room: a batch still ends after at most
    /// [`BATCH_SIZE`] polls, however few its paced size allows.
    #[test]
    fn test_full_run_queue_of_requeuing_tasks_keeps_service_bounded() {
        /// Polls of all tasks together, several batches of the maximum size.
        const POLLS: usize = 8 * BATCH_SIZE;

        Runner::new(config()).start(|context| async move {
            // Let the tasks the runner started leave the run queue first.
            reschedule().await;

            // As many tasks as the run queue holds, whose polls outlast the
            // backlog slice. They share the longest run of their polls between
            // two service passes.
            let polls = Arc::new(AtomicUsize::new(0));
            let runs = Arc::new(Mutex::new((Runs::default(), 0)));
            let tasks: Vec<_> = (0..CAPACITY)
                .map(|_| {
                    let polls = polls.clone();
                    let runs = runs.clone();
                    context.child("requeuer").spawn(move |_| async move {
                        while polls.fetch_add(1, Ordering::Relaxed) < POLLS {
                            let began = Instant::now();
                            while began.elapsed() < 2 * BACKLOG_SLICE {
                                std::hint::spin_loop();
                            }

                            {
                                let mut runs = runs.lock();
                                let (_, run) = runs.0.count();
                                runs.1 = run.max(runs.1);
                            }

                            reschedule().await;
                        }
                    })
                })
                .collect();

            for task in tasks {
                task.await.unwrap();
            }

            let longest = runs.lock().1;
            assert!(
                (1..=BATCH_SIZE).contains(&longest),
                "{longest} polls ran between two service passes"
            );
        });
    }
}
