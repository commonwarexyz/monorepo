//! Pool workers' threads, ordinary-task polling, stealing, and shutdown
//! cleanup.
//!
//! Each runner polls ordinary tasks on a pool of workers: worker zero on the
//! thread calling [`crate::Runner::start`], and each other worker on a thread
//! named `iou-pool-{index}`, which [`Threads`] starts and joins.
//!
//! This module holds the runtime layer of pool workers: their OS threads, the
//! polling of ordinary tasks in timed batches ([`Worker::poll_pool`]) and the
//! steal before parking on [`Worker`], and a pool worker's shutdown cleanup
//! ([`Worker::cleanup_pool`]). The scheduling structure that every task and
//! thread reaches ([`Pool`], run queues, global queue, idle state, timers, and
//! the shutdown barrier state) lives in [`sched::pool`].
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

/// Time a pool worker spends on a batch of task polls before its next service
/// pass, unless the batch runs out of tasks or polls first. Its timers and I/O
/// completions then wait about as long behind long polls as behind short ones
/// (see [`Worker::poll_pool`]).
pub(super) const BATCH_TIME: Duration = Duration::from_micros(200);

/// Time a pool worker spends on a batch instead of [`BATCH_TIME`] while its
/// latest service pass left work behind (see [`Worker::backlog`]).
///
/// A pass expires at most one [`BUDGET`] of sleeps and one of request
/// deadlines, so the rest of a storm waits for the passes after it. A budget's
/// pass is short next to this slice, so tasks keep most of the worker while a
/// backlog drains.
///
/// [`BUDGET`]: crate::iouring::wheel::BUDGET
pub(super) const BACKLOG_SLICE: Duration = Duration::from_micros(50);

/// Most polls a batch makes between two reads of the clock, and so the most
/// long polls that a run of short ones can hide.
const MAX_STEP: u64 = 16;

/// The poll count at which a batch reads the clock again, after `polled` polls
/// in `elapsed` with `left` until its end. It waits for half of the polls that
/// still fit at this rate, but for at least one, and for at most twice as many
/// as were made or [`MAX_STEP`], whichever is fewer. Neither a few short polls
/// nor a long run of them can then hide many long ones behind them.
fn recheck(polled: usize, elapsed: Duration, left: Duration) -> usize {
    let polls = polled as u64;
    let fit = left.as_nanos() as u64 * polls / (elapsed.as_nanos() as u64).max(1);
    polled + (fit / 2).clamp(1, (2 * polls).min(MAX_STEP)) as usize
}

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

impl Worker {
    /// Poll a bounded batch of ordinary tasks from this pool worker's run queue
    /// and the pool's global queue. The root, mailbox, timers, and I/O all wait
    /// for the batch to end, so it must end even if a task keeps waking itself.
    ///
    /// The batch ends [`BATCH_TIME`] after it starts, or [`BACKLOG_SLICE`]
    /// after while the latest service pass left work behind (see
    /// [`Worker::backlog`]). It ends sooner if the worker's next sleep or
    /// request deadline comes due in between, since only a pass fires it, and
    /// after one poll if that deadline came due between the latest pass and the
    /// start, unless a backlog was left. The deadline is the cached bound at
    /// the start, which can be early, costing an extra pass, and misses
    /// registrations made during the batch.
    ///
    /// The batch times itself. It reads the clock at its start, after its first
    /// poll, and then where [`recheck`] places the next read from the rate of
    /// its polls so far. Short polls cost few reads, and polls of a steady
    /// length overrun the end by at most about one of them. While a backlog is
    /// left, the batch reads the clock after every poll, so polls of any length
    /// overrun the slice by at most one. Each read after a poll, and one more
    /// at the end of a full batch, also paces the forced looks at the global
    /// queue ([`Shift::pace`]), so the picks themselves read no clock.
    ///
    /// A batch past its end goes on until the run queue has room. A pass into a
    /// full queue still fires one due sleep, whose wake would overflow the
    /// queue and move its newest half, with a task that has just requeued
    /// itself, to the back of the global queue. A poll that does not requeue
    /// its task leaves room, so this usually takes a few polls. While every
    /// task requeues itself, [`BATCH_SIZE`] polls end the batch regardless.
    #[inline]
    pub(super) fn poll_pool(
        &self,
        pool: &Pool,
        searcher: &mut Searcher<'_>,
        shift: &mut Shift<'_>,
        owner: NonZeroU64,
    ) {
        // A turn often starts with nothing to poll, as after a wait that a
        // completion or a timer ended, so look before reading the clock.
        let Some(mut runnable) = self.next_runnable(shift) else {
            return;
        };

        let start = Instant::now();
        let time = if self.backlog {
            BACKLOG_SLICE
        } else {
            BATCH_TIME
        };
        let mut end = start + time;
        // A backlog keeps its bound due, so only a later one cuts its slice.
        if let Some(deadline) = self.local.borrow().next_deadline()
            && (deadline > start || !self.backlog)
        {
            end = end.min(deadline);
        }

        let mut polled = 0;
        let mut check = 1;
        loop {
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

            polled += 1;
            if polled == BATCH_SIZE {
                // The polls since the last reading pace the next forced look
                // too, so slow ones at the end of a full batch bring it
                // forward.
                shift.pace(polled, start.elapsed());
                break;
            }

            if polled == check {
                let now = Instant::now();
                shift.pace(polled, now - start);
                if now < end {
                    check = if self.backlog {
                        polled + 1
                    } else {
                        recheck(polled, now - start, end - now)
                    };
                } else if self.local.borrow().ready().room() > 0 {
                    break;
                } else {
                    check += 1;
                }
            }

            let Some(next) = self.next_runnable(shift) else {
                break;
            };
            runnable = next;
        }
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
    use super::{BACKLOG_SLICE, BATCH_TIME, recheck};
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
                idle::{
                    REST,
                    tests::{WakePoint, on_wake_point},
                },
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
        collections::HashSet,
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

    /// A poll that outlasts the backlog slice, so one ends a batch while a
    /// backlog is left, but is short enough that a batch of [`BATCH_TIME`]
    /// makes several.
    const LONG_POLL: Duration = BACKLOG_SLICE.saturating_add(Duration::from_micros(10));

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

    /// Spawn a poller whose every poll spins for [`LONG_POLL`], and whose final
    /// state ends with the longest run of its polls between two service passes
    /// while `draining` was set.
    fn spin_while_draining(
        context: &Context,
        draining: Arc<AtomicBool>,
    ) -> LongPoller<(Runs, usize)> {
        LongPoller::spawn_until(
            context,
            LONG_POLL,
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

    /// A callback wake queues the woken task on its pool worker, even while
    /// another worker is parked and could take it from the global queue.
    ///
    /// The callback queues one unmarked runnable, and holds its worker while
    /// a parked peer wakes for other work and then searches for more. Only
    /// the worker that ran the callback polls the wakee.
    #[test]
    fn test_callback_wake_on_a_pool_worker_keeps_the_task_there() {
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

            // The waker runs in the peer's turn outside a task poll. It
            // blocks after waking the sleeper while the third worker drains
            // the global queue and searches before parking again.
            let (woke_tx, woke_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let (waker, waker_thread) = spawn_elsewhere(&context, {
                let pool = pool.clone();
                async move {
                    let Role::Pool(index) = Local::current().unwrap().borrow().role() else {
                        unreachable!("pool worker expected");
                    };
                    on_next_park(&pool, index, ParkPoint::AfterMessages, move || {
                        wake.send(()).unwrap();
                        woke_tx.send(index).unwrap();
                        release_rx.recv_timeout(TEST_TIMEOUT).unwrap();
                    });
                }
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
            // callback returns.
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
                    let waiting = Arc::new(AtomicUsize::new(0));
                    let mut senders = Vec::new();
                    let mut waiters = Vec::new();
                    for _ in 0..WAITERS {
                        let (sender, receiver) = oneshot::channel::<usize>();
                        senders.push(sender);
                        let lags = lags.clone();
                        let polls = polls.clone();
                        let waiting = waiting.clone();
                        waiters.push(context.child("waiter").spawn(move |_| async move {
                            waiting.fetch_add(1, Ordering::Relaxed);
                            let before = receiver.await.unwrap();
                            lags.lock().push(polls.load(Ordering::Relaxed) - before);
                        }));
                    }

                    // A batch can end before it has polled them all, and those
                    // left would overflow the run queue with the requeuers.
                    while waiting.load(Ordering::Relaxed) < WAITERS {
                        reschedule().await;
                    }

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
    /// the interval. Each poll of the yielder spins for a millisecond, so it
    /// ends its batch, and the batch's one reading after it brings the forced
    /// looks to every [`MIN_SPAN`] picks. Each task of a chain of foreign
    /// spawns, queued while its predecessor polls, then waits for at most that
    /// many of the yielder's polls.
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

            // The first task waits for wherever the countdown stood. The
            // reading after the yielder's next poll already paces the wait of
            // the second.
            assert_eq!(records.len(), CHAIN);
            for (index, pair) in records.windows(2).enumerate() {
                let waited = pair[1] - pair[0];
                assert!(
                    waited <= MIN_SPAN as usize,
                    "task {} waited {waited} polls",
                    index + 1
                );
            }
        });
    }

    /// A busy worker whose polls are short keeps the configured interval. After
    /// a first chain of foreign spawns, each task of a later chain waits for
    /// about an interval of the yielder's polls. A host that preempts the
    /// worker reads as a long poll and cuts the next few gaps, until a batch of
    /// short polls restores the span, so half the gaps, not all, must keep the
    /// interval. A busy host can cut more than that in one chain, so one of a
    /// few chains must keep them.
    #[test]
    fn test_short_polls_keep_the_global_look_at_the_interval() {
        /// Tasks in each chain of foreign spawns.
        const CHAIN: usize = 13;
        /// Chains after the first that may keep the interval.
        const TRIES: usize = 4;
        let interval = config().global_queue_interval().get();
        Runner::new(config()).start(|context| async move {
            let yielder = LongPoller::spawn(&context, Duration::ZERO);
            chain_quick_foreign_spawns(context.child("chain"), yielder.counter(), CHAIN).await;

            // A kept gap waits out the other polls of a whole interval, or of
            // several if the helper spawned the next task late. Paced looks
            // would come every few polls in every chain.
            let mut cut = Vec::new();
            for _ in 0..TRIES {
                let records =
                    chain_quick_foreign_spawns(context.child("chain"), yielder.counter(), CHAIN)
                        .await;
                assert_eq!(records.len(), CHAIN);
                let gaps: Vec<usize> = records.windows(2).map(|pair| pair[1] - pair[0]).collect();
                let kept = gaps
                    .iter()
                    .filter(|&&waited| waited >= interval as usize - 1);
                if kept.count() >= gaps.len() / 2 {
                    break;
                }
                cut.push(gaps);
            }
            yielder.stop().await;
            assert!(cut.len() < TRIES, "interval {interval}: waited {cut:?}");
        });
    }

    /// A batch reads the clock again after half of the polls that still fit at
    /// its rate so far, but after at least one poll, and after at most twice as
    /// many as it has made and at most [`MAX_STEP`].
    #[test]
    fn test_recheck_halves_the_polls_that_fit() {
        let us = Duration::from_micros;

        // Of the 20 polls of 10 us that fit after the first 10, wait for 10,
        // then for 5 of the 10 that fit after 20.
        assert_eq!(recheck(10, us(100), us(200)), 20);
        assert_eq!(recheck(20, us(200), us(100)), 25);

        // Once at most three fit, read the clock after each poll.
        assert_eq!(recheck(40, us(400), us(39)), 41);
        assert_eq!(recheck(1, us(500), us(1)), 2);

        // Polls too short to measure at most triple the count, and never hide
        // more than `MAX_STEP` polls.
        assert_eq!(recheck(1, Duration::ZERO, BATCH_TIME), 3);
        assert_eq!(recheck(3, Duration::ZERO, BATCH_TIME), 9);
        assert_eq!(recheck(9, Duration::ZERO, BATCH_TIME), 25);
        assert_eq!(recheck(41, Duration::ZERO, BATCH_TIME), 57);
    }

    /// While a backlog is left, a batch lasts its slice, although the bound the
    /// backlog leaves is due from the start, and ends after the first poll that
    /// outlasts the slice, however short the polls before it were.
    ///
    /// Many timers due at once, whose wakes do nothing, keep a backlog over
    /// several passes while one task requeues itself. In each batch, its first
    /// polls are short and those after them outlast the slice.
    #[test]
    fn test_backlog_slice_ends_after_the_first_long_poll() {
        /// Due timers, enough for several passes of at most a budget each.
        const TIMERS: usize = 16 * BUDGET as usize;

        /// Short polls at the start of each batch.
        const SHORT: usize = 3;

        Runner::new(config()).start(|context| async move {
            let poller = LongPoller::spawn_until(
                &context,
                Duration::ZERO,
                (Runs::default(), None, 0usize),
                |(runs, inserted, longest)| {
                    let (turn, run) = runs.count();
                    let local = Local::current().unwrap();
                    if inserted.is_none() {
                        let mut local = local.borrow_mut();
                        for _ in 0..TIMERS {
                            local.timers_mut().insert_due(Waker::noop().clone());
                        }

                        *inserted = Some(turn);
                        return false;
                    }

                    // The batch that inserted the timers began without a
                    // backlog.
                    if *inserted == Some(turn) {
                        return false;
                    }

                    // The backlog has drained once no due bound is left.
                    let bound = local.borrow().next_deadline();
                    if bound.is_none_or(|bound| bound > Instant::now()) {
                        return true;
                    }

                    *longest = run.max(*longest);
                    if run > SHORT {
                        let began = Instant::now();
                        while began.elapsed() < 2 * BACKLOG_SLICE {
                            std::hint::spin_loop();
                        }
                    }

                    false
                },
            );
            let (_, _, longest) = poller.finish().await;

            // Were each batch cut at the due bound, it would hold one poll.
            // Were the clock read where `recheck` places it, long polls would
            // hide behind the short ones.
            assert!(
                (2..=SHORT + 1).contains(&longest),
                "longest run of polls between passes beside a backlog: {longest}"
            );
        });
    }

    /// The first batch after an idle wait ends once the deadline the worker
    /// parked with comes due, so the sleep does not wait for the rest of it.
    ///
    /// The worker parks with a sleep registered. Shortly before the sleep's
    /// deadline, a thread outside the pool spawns a task that requeues itself,
    /// which ends the wait. Its first poll spins past the deadline, so a pass
    /// must come before its second. A round in which the wait ends too late to
    /// poll the task before the deadline shows nothing and is repeated.
    #[test]
    fn test_due_sleep_ends_the_first_batch_after_an_idle_wait() {
        /// Time from the sleep's start to its deadline.
        const LEAD: Duration = Duration::from_millis(2);

        Runner::new(config()).start(|context| async move {
            let give_up = Instant::now() + TEST_TIMEOUT;
            loop {
                assert!(
                    Instant::now() < give_up,
                    "a wait must end before its deadline"
                );
                let begin = Instant::now() + LEAD - BATCH_TIME / 2;
                let sleeper = context
                    .child("sleeper")
                    .spawn(|context| async move { context.sleep(LEAD).await });
                let (spawned, poller) = oneshot::channel();
                let spawner = thread::spawn({
                    let context = context.child("foreign");
                    move || {
                        wait_until_every_worker_waits(&context.shared.pool);
                        spin_until(|| Instant::now() >= begin, "the clock must advance");

                        // The first poll records whether it began before the
                        // deadline, by less than a batch lasts, and the second
                        // whether a pass came in between.
                        let poller = LongPoller::spawn_until(
                            &context,
                            Duration::ZERO,
                            (Runs::default(), None, false),
                            |(runs, ahead, cut)| {
                                let (_, run) = runs.count();
                                if ahead.is_some() {
                                    *cut = run == 1;
                                    return true;
                                }

                                let local = Local::current().unwrap();
                                let bound = local.borrow().next_deadline();
                                let began = Instant::now();
                                let bound = bound
                                    .filter(|bound| (began..began + BATCH_TIME).contains(bound));
                                if let Some(bound) = bound {
                                    spin_until(
                                        || Instant::now() >= bound,
                                        "the deadline must come due",
                                    );
                                }

                                *ahead = Some(bound.is_some());
                                false
                            },
                        );
                        assert!(spawned.send(poller).is_ok(), "the root awaits the poller");
                    }
                });

                let (_, ahead, cut) = poller.await.unwrap().finish().await;
                spawner.join().unwrap();
                sleeper.await.unwrap();
                if ahead == Some(true) {
                    assert!(cut, "the first batch after a wait outlasted a deadline");
                    break;
                }
            }
        });
    }

    /// A deadline that comes due between a pass that left no backlog and the
    /// next batch ends that batch after one poll, so a pass fires it before the
    /// second. The polls are short, so without the deadline the batch would
    /// make many of them first.
    ///
    /// The deadline is a sleep's, or that of a receive that never completes.
    #[rstest::rstest]
    #[case::sleep(false)]
    #[case::request(true)]
    fn test_deadline_due_before_a_batch_ends_it_after_one_poll(#[case] request: bool) {
        /// Time from the receive's registration to its deadline, enough for
        /// the pass that installs it.
        const LEAD: Duration = Duration::from_millis(20);

        Runner::new(config()).start(|context| async move {
            let pool = context.shared.pool.clone();

            // A task that requeues itself. Its second poll after the deadline
            // came due records whether a pass came between the two.
            let due = Arc::new(AtomicBool::new(false));
            let poller =
                LongPoller::spawn_until(&context, Duration::ZERO, (Runs::default(), 0, false), {
                    let due = due.clone();
                    move |(runs, polls, cut)| {
                        let (_, run) = runs.count();
                        *polls += usize::from(due.load(Ordering::Relaxed));
                        *cut = run == 1;
                        *polls == 2
                    }
                });

            // Its first poll runs cold and can outlast a batch by itself, so
            // let it poll for a few turns first.
            for _ in 0..16 {
                reschedule().await;
            }

            // This turn's pass installs the receive's deadline.
            let (socket, _peer) = UnixStream::pair().unwrap();
            let receive = request.then(|| {
                Operation::register(Request::Recv(RecvRequest {
                    fd: Arc::new(socket.into()),
                    buf: IoBufMut::zeroed(1),
                    offset: 0,
                    len: 1,
                    exact: true,
                    deadline: Some(Instant::now() + LEAD),
                }))
            });

            // Once that pass is over, wait until the receive is due, or
            // register a timer that already is.
            on_next_park(&pool, 0, ParkPoint::AfterMessages, move || {
                let local = Local::current().unwrap();
                if request {
                    let bound = local.borrow().driver().next_deadline();
                    let bound = bound.expect("the pass must install the deadline");
                    spin_until(|| Instant::now() >= bound, "the deadline must come due");
                } else {
                    let mut local = local.borrow_mut();
                    local.timers_mut().insert_due(Waker::noop().clone());
                }

                due.store(true, Ordering::Relaxed);
            });

            let (_, _, cut) = poller.finish().await;
            assert!(cut, "a batch that began past a deadline made a second poll");

            if let Some(receive) = receive {
                assert!(matches!(
                    receive.await,
                    Ok(RequestOutput::Recv(Err((_, Error::Timeout))))
                ));
            }
        });
    }

    /// A storm of sleeps due at once beside a task whose every poll outlasts
    /// the backlog slice. Each expiry pass fires one budget, about one group's
    /// worth, and each group completes its other sleeps early once woken. While
    /// the storm drains, each pass leaves sleeps behind, so the slice ends each
    /// batch after one long poll and every group after the first waits for
    /// about one of them, not a batch of [`BATCH_TIME`]. Once the storm has
    /// drained, a pass that reaches every due deadline clears the backlog,
    /// possibly after a few more sliced passes while a stale bucket bound stays
    /// early, and the long polls get batches of about [`BATCH_TIME`] again.
    #[test]
    fn test_expiry_backlog_keeps_pace_with_long_polls() {
        /// Groups of sleeps, each owned by one task.
        const GROUPS: usize = 4;

        /// Offset to the storm's deadline, kept below the ten-second metrics
        /// interval and crossed by advancing the service clock once every group
        /// has registered.
        const LEAD: Duration = Duration::from_secs(5);

        /// Long polls measured after the storm, enough to span full batches
        /// after several cut short while the backlog lingers.
        const MEASURED: usize = 4 * BATCH_SIZE;

        // Restore the service clock, which the test advances.
        let _clock = timers::tests::reset_clock_on_drop();
        Runner::new(config()).start(|context| async move {
            // A task that requeues itself after a long poll. It measures the
            // longest run of its polls that share one service time, so no pass
            // came between them, while the storm drains and in the turns that
            // start after it has drained. The storm drains from the first
            // completion of a sleep until no group is left. It also advances
            // the service clock to the storm's deadline.
            let draining = Arc::new(AtomicBool::new(false));
            let left = Arc::new(AtomicUsize::new(GROUPS));
            let registered = Arc::new(AtomicUsize::new(0));
            let spinner = LongPoller::spawn_until(
                &context,
                LONG_POLL,
                (Runs::default(), false, None, 0usize, 0usize, 0usize),
                {
                    let draining = draining.clone();
                    let left = left.clone();
                    let registered = registered.clone();
                    move |(runs, due, drained, storm, after, measured)| {
                        let (turn, run) = runs.count();
                        if !*due {
                            if registered.load(Ordering::Relaxed) == GROUPS {
                                timers::tests::advance_clock(LEAD);
                                *due = true;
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
            // long poll, behind at most one short poll of a group. Without it,
            // a batch would hold about `BATCH_TIME` of them.
            assert!(
                (1..=2).contains(&storm),
                "longest run of long polls between passes while the storm drained: {storm}"
            );

            // A pass soon after the storm cleared the backlog, so the batches
            // between later passes last about `BATCH_TIME`, not a slice, and no
            // longer.
            let full = BATCH_TIME.as_micros().div_ceil(LONG_POLL.as_micros()) as usize;
            assert!(
                (2..=full).contains(&after),
                "longest run of long polls between passes in {MEASURED} after the storm: {after}"
            );
        });
    }

    /// A storm of request deadlines due at once beside a task whose every poll
    /// outlasts the backlog slice. Each expiry pass times out one budget of
    /// requests. While the storm drains, each pass leaves requests behind, so
    /// the slice ends each batch after one long poll and each further budget
    /// waits for about one of them, not a full batch. Queued requests time out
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
    /// pass must still follow a slice, not a full batch of long polls.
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
    /// later woken by a callback on worker one once this worker is parked.
    /// The callback queues the traveller unmarked, so worker one polls it.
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

            // Wake the traveller outside a task poll, on the other worker.
            let (waker, other) = spawn_elsewhere(&context, async move {
                spin_until(|| is_waiting(&pool, 0), "worker zero must park");
                on_next_park(&pool, 1, ParkPoint::AfterMessages, move || {
                    finish.send(()).unwrap();
                });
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

    /// A parked worker steals tasks queued behind a long poll. The first wake
    /// kicks it, and it takes half each time it runs dry, including the last
    /// runnable once it is alone and still marked.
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
                    || elsewhere.load(Ordering::SeqCst) == woken,
                    "tasks queued behind the long poll must be stolen",
                );

                for task in tasks {
                    task.await.unwrap();
                }
            });
        }
    }

    /// A last look before parking can find a lone runnable marked by an
    /// in-poll wake whose kick was suppressed by the peer's held search count.
    #[test]
    fn test_last_look_takes_a_lone_in_poll_wake() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            let root = thread::current().id();

            // The second task returns pending on its first poll, keeping its
            // waker, and records the thread of its second poll.
            let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
            let ran_on = Arc::new(Mutex::new(None));
            let second = context.child("recorder").spawn({
                let (waker, ran_on) = (waker.clone(), ran_on.clone());
                let mut polled = false;
                move |_| {
                    poll_fn(move |cx| {
                        if !polled {
                            polled = true;
                            *waker.lock() = Some(cx.waker().clone());
                            return Poll::Pending;
                        }

                        *ran_on.lock() = Some(thread::current().id());
                        Poll::Ready(())
                    })
                }
            });

            // Once both workers wait, the second task's first poll has
            // returned.
            every_worker_waits(&pool).await;

            // Spawned while this worker queues nothing else, so it runs here.
            let first = context.child("first").spawn({
                let ran_on = ran_on.clone();
                move |context| async move {
                    let holding = Arc::new(AtomicBool::new(false));
                    let queued = Arc::new(AtomicBool::new(false));
                    on_next_park(&pool, 1, ParkPoint::BeforeIdle, {
                        let holding = holding.clone();
                        let queued = queued.clone();
                        move || {
                            holding.store(true, Ordering::SeqCst);
                            spin_until(
                                || queued.load(Ordering::SeqCst),
                                "the first task must queue the second",
                            );
                        }
                    });

                    let spawner = context.child("trigger");
                    let trigger = thread::spawn(move || spawner.spawn(|_| async {}))
                        .join()
                        .unwrap();
                    spin_until(|| holding.load(Ordering::SeqCst), "worker one must search");

                    // Publish the wake while the peer is between its search
                    // and its idle publication, then let its last look run.
                    waker.lock().take().unwrap().wake();
                    queued.store(true, Ordering::SeqCst);
                    spin_until(
                        || ran_on.lock().is_some(),
                        "worker one's last look must find the wakee",
                    );
                    (thread::current().id(), trigger)
                }
            });

            let (first_on, trigger) = first.await.unwrap();
            trigger.await.unwrap();
            second.await.unwrap();
            assert_eq!(first_on, root, "the first task ran elsewhere");
            assert_ne!(
                ran_on.lock().unwrap(),
                root,
                "the lone wakee must be stolen while its waker polls"
            );
        });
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

    /// A lone in-poll wake lets a parked peer run the wakee during the poll.
    #[test]
    fn test_parked_peer_steals_lone_wake_while_the_waker_polls() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            let wakee = Recorded::spawn(&context, 1);
            every_worker_waits(&pool).await;
            assert!(is_waiting(&pool, 1));

            wakee.wake();
            // Worker zero is still polling the root, so only the parked peer
            // can run the wakee.
            spin_until(|| wakee.ran() == 1, "the parked peer must run the wakee");
            for task in wakee.tasks {
                task.await.unwrap();
            }
        });
    }

    /// A wake from outside the pool that ends an idle wait notifies only the
    /// worker that runs the task. That worker finds nothing else queued when it
    /// returns its search count before the poll, so the other parked worker is
    /// left alone.
    #[test]
    fn test_foreign_wake_after_an_idle_wait_wakes_one_worker() {
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
            let pool = context.shared.pool.clone();
            let wakee = Recorded::spawn(&context, 1);
            every_worker_waits(&pool).await;
            let notified = notifications(&pool.mailbox(2).unparker);

            // Workers one and two were seen waiting, so from here on both have
            // waited for at least this long.
            thread::sleep(REST);

            // This root poll holds worker zero, so the wake claims worker one.
            thread::scope(|scope| {
                scope.spawn(|| wakee.wake());
            });
            spin_until(|| wakee.ran() == 1, "worker one must run the wakee");
            assert_eq!(notifications(&pool.mailbox(2).unparker), notified);

            for task in wakee.tasks {
                task.await.unwrap();
            }
        });
    }

    /// A lone wake in a deferred callback leaves an unmarked runnable and
    /// sends no kick.
    #[test]
    fn test_lone_callback_wake_does_not_offer_work_to_a_peer() {
        struct Callback {
            wakee: Option<Waker>,
            pool: Arc<Pool>,
        }

        // The destructor runs in a deferred callback batch.
        #[allow(clippy::manual_noop_waker)]
        impl Wake for Callback {
            fn wake(self: Arc<Self>) {}
        }

        impl Drop for Callback {
            fn drop(&mut self) {
                let notified = notifications(&self.pool.mailbox(1).unparker);
                self.wakee.take().unwrap().wake();
                assert_eq!(Local::current().unwrap().borrow().ready().len(), 1);
                assert_eq!(notifications(&self.pool.mailbox(1).unparker), notified);
                assert!(!self.pool.has_stealable(1));
            }
        }

        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            let wakee = Recorded::spawn(&context, 1);
            every_worker_waits(&pool).await;

            let callback = Callback {
                wakee: wakee.wakers.lock().pop(),
                pool,
            };
            Local::current()
                .unwrap()
                .borrow_mut()
                .defer_drop(Waker::from(Arc::new(callback)));
            for task in wakee.tasks {
                task.await.unwrap();
            }
        });
    }

    /// A self-wake leaves an unmarked runnable and sends no kick.
    #[test]
    fn test_lone_self_wake_does_not_offer_work_to_a_peer() {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;
            let notified = notifications(&pool.mailbox(1).unparker);
            let checked = Arc::new(AtomicBool::new(false));

            context
                .child("self_waker")
                .spawn({
                    let checked = checked.clone();
                    move |_| async move {
                        // Observe the runnable after the final self-wake of
                        // the batch, before the next batch can pop it. The
                        // task wakes itself until then.
                        on_next_park(&pool, 0, ParkPoint::AfterMessages, {
                            let (pool, checked) = (pool.clone(), checked.clone());
                            move || {
                                assert_eq!(Local::current().unwrap().borrow().ready().len(), 1);
                                assert_eq!(notifications(&pool.mailbox(1).unparker), notified);
                                assert!(!pool.has_stealable(1));
                                checked.store(true, Ordering::Relaxed);
                            }
                        });
                        while !checked.load(Ordering::Relaxed) {
                            reschedule().await;
                        }
                    }
                })
                .await
                .unwrap();
            assert!(checked.load(Ordering::Relaxed));
        });
    }

    /// A finished task's wake of its joiner leaves an unmarked runnable and
    /// sends no kick, since that task's future has already returned. The joiner
    /// spawns and awaits an empty task on worker zero, alone there, while
    /// worker one is parked.
    #[test]
    fn test_join_wake_does_not_offer_the_joiner_to_a_peer() {
        /// What the joiner's wake left, before any worker could repoll it: the
        /// runnables queued on worker zero, whether worker one could steal one,
        /// and worker one's notifications.
        type Left = (usize, bool, u32);

        /// Wakes the joiner and records what that left.
        struct Join {
            joiner: Waker,
            pool: Arc<Pool>,
            left: Arc<Mutex<Option<Left>>>,
        }

        impl Wake for Join {
            fn wake(self: Arc<Self>) {
                self.joiner.wake_by_ref();
                *self.left.lock() = Some((
                    Local::current().unwrap().borrow().ready().len(),
                    self.pool.has_stealable(1),
                    notifications(&self.pool.mailbox(1).unparker),
                ));
            }
        }

        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            every_worker_waits(&pool).await;
            let notified = notifications(&pool.mailbox(1).unparker);
            let left = Arc::new(Mutex::new(None));

            // The joiner is a task, since a wake of the root queues nothing.
            context
                .child("joiner")
                .spawn({
                    let left = left.clone();
                    |context| async move {
                        let mut joined = context.child("joined").spawn(|_| async {});
                        poll_fn(|cx| {
                            let join = Waker::from(Arc::new(Join {
                                joiner: cx.waker().clone(),
                                pool: pool.clone(),
                                left: left.clone(),
                            }));
                            joined.poll_unpin(&mut TaskContext::from_waker(&join))
                        })
                        .await
                        .unwrap();
                    }
                })
                .await
                .unwrap();

            assert_eq!(*left.lock(), Some((1, false, notified)));
        });
    }

    /// The runnables a steal moves keep their order in the thief's run queue,
    /// so the oldest runs first. The root wakes four idle tasks on worker zero,
    /// and worker one, kicked by the first wake, waits until all four are
    /// queued, then steals the two oldest. The second wakes itself until the
    /// first has run, so polling it first would let it hold the first back.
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

                // Worker one waits until the fourth wake is queued as well.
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
    /// spawn claims worker one. Its task wakes a lone idle task into worker
    /// one's run queue and blocks until another worker has run it, while the
    /// root holds worker zero.
    #[test]
    fn test_task_poll_returns_an_inherited_count() {
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
            let pool = context.shared.pool.clone();
            let woken = Recorded::spawn(&context, 1);

            // Once every worker waits, the wakee is idle.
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
                        "a parked worker must take the wakee behind the poll",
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
            // worker polls both tasks, so the search finds nothing. A batch can
            // end after one poll, so that may take the root several turns.
            backlog.wake();
            woke.store(true, Ordering::SeqCst);
            spin_until(
                || drain.load(Ordering::SeqCst),
                "worker one must take a count to search",
            );

            let deadline = Instant::now() + TEST_TIMEOUT;
            while backlog.ran() < 2 {
                assert!(Instant::now() < deadline, "both tasks must run");
                reschedule().await;
            }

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

    /// Service stays bounded while every task requeues itself in a full run
    /// queue. No poll leaves room, so every batch goes on past its end, but
    /// only until it has made [`BATCH_SIZE`] polls.
    #[test]
    fn test_full_run_queue_of_requeuing_tasks_keeps_service_bounded() {
        /// Polls of all tasks together, several batches of the maximum size.
        const POLLS: usize = 8 * BATCH_SIZE;

        Runner::new(config()).start(|context| async move {
            // Let the tasks the runner started leave the run queue first.
            reschedule().await;

            // As many tasks as the run queue holds, a few of whose polls last
            // longer than a batch. They share the longest run of their polls
            // between two service passes.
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
            assert_eq!(Local::current().unwrap().borrow().ready().room(), 0);

            for task in tasks {
                task.await.unwrap();
            }

            // Past its end, each batch ran on to the maximum and no further.
            assert_eq!(runs.lock().1, BATCH_SIZE);
        });
    }
}
