//! The pool of threads that run blocking tasks and the blocking I/O worker
//! that performs their I/O.
//!
//! [`Pool`] counts every reserved blocking task and every blocking thread, so
//! shutdown waits for each of them.
//!
//! # Blocking threads
//!
//! A blocking thread that finds no queued task waits idle on its blocking
//! worker's parker, listed in [`Pool`]. A spawn wakes the most recently idle
//! thread, so surplus threads reach their keep-alive and exit, down to the
//! configured minimum. The runner starts that minimum before its root, and the
//! threads that remain at the minimum wait without a deadline. A new thread
//! takes the lowest number that no thread holding a slot uses for its name.
//!
//! A blocking thread runs each task as the root of its blocking worker, a solo
//! worker without a ring. The worker closes the task's I/O and sleeps when the
//! task ends, and takes a new mailbox and new timers before the thread waits
//! for the next task. A worker that fails is replaced by a new one.
//!
//! # Blocking I/O
//!
//! A blocking worker has no ring, since the kernel resources of a ring (a file
//! descriptor, ring memory, a pool of io-wq workers, and a storage queue depth)
//! must not grow with blocking concurrency. The task's [`Root`] keeps a proxy
//! on the thread, which hands each I/O request to the blocking I/O worker by
//! mailbox, and destroying the root releases the requests that an operation
//! still observes (see [`proxy`]). The runner starts the blocking I/O worker
//! with its pool and stops it once every blocking thread has exited. The
//! blocking I/O worker is a solo worker with a ring and runs no task.
//!
//! [`proxy`]: crate::iouring::engine::proxy

use super::{Config, Launch, Resident, Shared, TaskRoot, Worker};
use crate::{
    iouring::{
        engine::{
            mailbox::{Mailbox, Message},
            park::{Parker, Unparker},
            proxy::Scope,
        },
        panics::{Panic, Panics},
        sched::local::Local,
    },
    utils::Panicker,
};
use commonware_utils::{
    bitmap::BitMap,
    sync::{Condvar, Mutex, MutexGuard},
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    mem,
    panic::resume_unwind,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    thread::{self, JoinHandle},
    time::Instant,
};

/// Registration, dispatch, and cleanup barrier for blocking tasks and the
/// threads that run them.
///
/// A blocking task waits in the queue until a blocking thread takes it. Its
/// spawn wakes the most recently idle blocking thread, or starts a new thread
/// while fewer than the configured maximum hold slots. Every blocking thread
/// checks the queue under the lock before it waits idle or gives up its slot,
/// so each queued task has a thread that will take it.
#[derive(Default)]
pub(super) struct Pool {
    /// Registration gate, counts, idle blocking threads, and queued blocking
    /// tasks, protected by one lock.
    state: Mutex<State>,
    /// Notify shutdown when the last reserved blocking task and blocking thread
    /// finish cleanup.
    done: Condvar,
}

/// Blocking tasks and threads that shutdown must still wait for, with the
/// blocking threads waiting idle and the blocking tasks waiting for a thread.
#[derive(Default)]
pub(super) struct State {
    /// Whether shutdown has stopped accepting new blocking tasks.
    pub(super) closed: bool,
    /// Live [`Reservation`]s, one per reserved blocking task whose factory,
    /// execution, or cleanup has not finished.
    pub(super) reservations: usize,
    /// Occupied slots, one per blocking thread that runs a task, waits idle for
    /// one, or is starting, at most the configured maximum.
    pub(super) slots: usize,
    /// Blocking threads that have not finished their final cleanup, including
    /// those that have given up their slot.
    pub(super) threads: usize,
    /// Unparkers of the blocking threads waiting idle, the most recently idle
    /// last.
    pub(super) idle: Vec<Unparker>,
    /// Blocking tasks that no thread has taken yet, oldest first.
    pub(super) queue: VecDeque<Launch<Reservation>>,
    /// Which numbers the blocking threads holding a slot use in their names, so
    /// a new thread takes the lowest free one and every number stays below the
    /// configured maximum.
    pub(super) numbers: BitMap,
}

impl State {
    /// Whether shutdown has nothing left to wait for.
    const fn is_done(&self) -> bool {
        self.reservations == 0 && self.threads == 0
    }

    /// Find the lowest number available for a new thread.
    fn next_number(&self) -> u64 {
        self.numbers
            .iter()
            .position(|taken| !taken)
            .map_or(self.numbers.len(), |number| number as u64)
    }

    /// Mark a number in use once its thread has started.
    fn claim_number(&mut self, number: u64) {
        if number == self.numbers.len() {
            self.numbers.push(true);
        } else {
            self.numbers.set(number, true);
        }
    }

    /// Remove the blocking thread waiting on `parker` from the idle list, if it
    /// is listed.
    fn withdraw(&mut self, parker: &Parker) {
        if let Some(index) = self
            .idle
            .iter()
            .position(|unparker| unparker.unparks(parker))
        {
            self.idle.remove(index);
        }
    }
}

impl Pool {
    /// Access the locked pool for white-box tests.
    #[cfg(test)]
    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock()
    }

    /// Reserve a blocking task before its factory runs, unless blocking
    /// registration has closed.
    pub(super) fn reserve(self: &Arc<Self>) -> Option<Reservation> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }

        // Closing registration under this same lock cannot miss an accepted
        // reservation.
        state.reservations += 1;
        Some(Reservation(self.clone()))
    }

    /// Stop accepting blocking tasks while retaining every existing
    /// reservation, refuse launches whose factories return afterwards, and wake
    /// the idle blocking threads so they exit.
    pub(super) fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        let idle = mem::take(&mut state.idle);
        drop(state);

        for unparker in idle {
            unparker.unpark();
        }
    }

    /// Release `state` after a change that can end shutdown's wait, notifying
    /// shutdown if it did.
    fn notify(&self, state: MutexGuard<'_, State>) {
        if state.is_done() {
            self.done.notify_all();
        }
    }

    /// Wait until every reserved blocking task has finished its cleanup and
    /// every blocking thread has exited. Call after [`Self::close`] so no new
    /// reservation can extend the count.
    pub(super) fn wait(&self) {
        let mut state = self.state.lock();
        while !state.is_done() {
            self.done.wait(&mut state);
        }
    }

    /// Queue a reserved blocking task unless blocking registration has closed,
    /// and wake the most recently idle blocking thread. Without one, start a
    /// thread while fewer than the configured maximum hold slots. The task goes
    /// to whichever blocking thread takes the oldest queued task next, which
    /// may be one that finishes its task first. The caller submits once the
    /// task's factory has returned, so tasks queue in the order of these calls
    /// rather than of their reservations.
    ///
    /// Returns `Err(launch)` after unlocking if registration has closed,
    /// without waking or starting a thread, so the caller can abort its subtree
    /// and destroy it unpolled outside any lock.
    ///
    /// A new thread is created under the lock and before the task is queued, so
    /// it can take the task only once the lock is released, and a failure
    /// leaves the task with the caller. Panics in the caller if thread creation
    /// fails, after destroying the task outside the lock. It does so even
    /// while other threads hold slots, rather than queue the task behind them,
    /// since their tasks may never end or may wait for this one.
    pub(super) fn submit(&self, launch: Launch<Reservation>) -> Result<(), Launch<Reservation>> {
        let mut state = self.state.lock();
        if state.closed {
            return Err(launch);
        }

        if let Some(unparker) = state.idle.pop() {
            state.queue.push_back(launch);
            drop(state);
            unparker.unpark();
            return Ok(());
        }

        let max = launch.shared.cfg.max_blocking_threads.get() as usize;
        if state.slots < max
            && let Err(error) = Self::start_thread(&mut state, &launch.shared, Parker::new(), false)
        {
            drop(state);
            drop(launch);
            panic!("failed to spawn thread: {error}");
        }

        state.queue.push_back(launch);
        Ok(())
    }

    /// Start the configured minimum of blocking threads for the runner of
    /// `shared`, which wait idle until a blocking task is spawned. Panics if
    /// thread creation fails.
    pub(super) fn start_minimum(&self, shared: &Arc<Shared>) {
        let mut state = self.state.lock();
        while state.slots < shared.cfg.min_blocking_threads as usize {
            // Each is listed idle from the start, so a spawn before it gets to
            // wait hands it the task rather than starting another thread.
            let parker = Parker::new();
            let unparker = parker.unparker();
            if let Err(error) = Self::start_thread(&mut state, shared, parker, true) {
                drop(state);
                panic!("failed to spawn thread: {error}");
            }

            state.idle.push(unparker);
        }
    }

    /// Start a blocking thread for the runner of `shared`, waiting through
    /// `parker` and already listed idle if `listed_idle`, and count it in
    /// `state`, the pool's locked state, unless thread creation fails.
    fn start_thread(
        state: &mut State,
        shared: &Arc<Shared>,
        parker: Parker,
        listed_idle: bool,
    ) -> std::io::Result<()> {
        #[cfg(test)]
        super::tests::before_blocking_thread(&shared.blocking)?;

        let number = state.next_number();
        let thread_shared = shared.clone();
        thread::Builder::new()
            .name(format!("iou-block-{number}"))
            .stack_size(shared.cfg.thread_stack_size)
            .spawn(move || {
                let _thread = ThreadGuard(thread_shared.blocking.clone());
                run_thread(thread_shared, number, parker, listed_idle);
            })?;

        state.claim_number(number);
        state.slots += 1;
        state.threads += 1;
        Ok(())
    }

    /// Take the oldest queued blocking task for the blocking thread named with
    /// `number`, already listed idle if `listed_idle`. With no task queued, the
    /// thread lists itself idle and waits on `parker` until a spawn or closure
    /// notifies it. While more threads than `cfg`'s minimum hold slots, it
    /// waits for at most `cfg`'s keep-alive in all.
    ///
    /// Returns `None`, after giving up the thread's slot and its number, once
    /// the pool has closed or the keep-alive has passed. The thread must then
    /// exit.
    fn next(
        &self,
        parker: &Parker,
        number: u64,
        listed_idle: bool,
        cfg: &Config,
    ) -> Option<Launch<Reservation>> {
        let mut state = self.state.lock();
        let mut expiry = None;

        // A thread is listed idle only while it waits below, or, when
        // [`Self::start_minimum`] listed it, before its first call, so it
        // withdraws a listing that no spawn or closure took.
        if listed_idle {
            state.withdraw(parker);
        }

        loop {
            if let Some(launch) = state.queue.pop_front() {
                return Some(launch);
            }

            if state.closed {
                break;
            }

            // A thread beyond the minimum keeps the deadline of its first wait,
            // also after a wait that ended without a task because another
            // thread took it first or the wake was spurious. A thread at the
            // minimum waits without a deadline, and takes a new deadline once
            // the count is above the minimum. A spawn starts a thread only when
            // none is listed idle, and the runner starts its minimum before any
            // spawn, so the count cannot exceed the minimum while such a thread
            // waits. A keep-alive beyond what the clock can represent means no
            // deadline.
            let deadline = if state.slots > cfg.min_blocking_threads as usize {
                let now = Instant::now();
                let deadline =
                    *expiry.get_or_insert_with(|| now.checked_add(cfg.blocking_keep_alive.get()));

                if deadline.is_some_and(|deadline| now >= deadline) {
                    break;
                }

                deadline
            } else {
                expiry = None;
                None
            };

            // A spawn or closure that pops this thread from the list after the
            // lock is released notifies after this observation, so the wait
            // returns at once or is woken.
            state.idle.push(parker.unparker());
            let seen = parker.observe();

            // The wait reports an unexpected futex error through tracing,
            // whose subscriber can panic. An unwind from here would end the
            // thread with its slot, its number, and its listing still held,
            // and a later spawn would wake no one. So a panic is contained,
            // and the thread goes round again as after any wake. A subscriber
            // that blocks keeps the thread listed meanwhile, so a spawn that
            // wakes it starts no thread, and its task can wait until the
            // subscriber returns.
            MutexGuard::unlocked(&mut state, || {
                Panics::contain(|| parker.park(seen, deadline));
            });

            state.withdraw(parker);
        }

        state.slots -= 1;
        state.numbers.set(number, false);
        None
    }

    /// Stop counting a blocking thread once it has finished its final cleanup.
    fn retire(&self) {
        let mut state = self.state.lock();
        state.threads -= 1;
        self.notify(state);
    }
}

/// Count a reserved blocking task until its cleanup finishes.
///
/// Retains only [`Pool`], allowing Shared and its storage hold to be released
/// before the count reaches zero.
pub(super) struct Reservation(
    /// Blocking pool whose reservation count includes this one.
    Arc<Pool>,
);

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.reservations -= 1;
        self.0.notify(state);

        #[cfg(test)]
        super::tests::after_release(&*self.0);
    }
}

impl Worker {
    /// Construct a blocking worker without a ring, which waits through
    /// `parker` and can run one root after another (see [`Self::renew`]).
    fn ringless(shared: Arc<Shared>, parker: Parker) -> Self {
        let local = Local::ringless(&parker);
        Self::new(shared, local, parker)
    }

    /// Prepare this blocking worker without a ring for another root once
    /// cleanup has finished the last one and its result has been taken. The
    /// worker keeps its parker and buffers and takes a new [`Local`], so the
    /// next root gets a new mailbox and timers, and [`Self::run_root`] gives it
    /// a new root waker. The I/O handles, sleeps, and wakers that an earlier
    /// root left behind keep its closed mailbox and timers. Panics if cleanup
    /// has not finished.
    pub(super) fn renew(&mut self) {
        assert!(self.finished, "a worker renews only after its cleanup");
        self.local = Rc::new(RefCell::new(Local::ringless(&self.parker)));
        self.finished = false;
    }
}

/// Run blocking tasks of the runner of `shared` on this thread, named with
/// `number`, oldest queued first, until none is queued and the runner's
/// blocking pool has closed, or the thread has waited idle for its keep-alive
/// while more than the minimum exist. The thread waits idle on its blocking
/// worker's parker, first `parker`, where it is already listed idle if
/// `listed_idle`. Each task runs as the root of the thread's blocking worker,
/// which has no ring, closes the task's registrations, and is renewed before
/// the thread takes the next task, or replaced if it failed.
fn run_thread(shared: Arc<Shared>, number: u64, parker: Parker, mut listed_idle: bool) {
    let mut worker = Worker::ringless(shared.clone(), parker);
    while let Some(launch) = shared.blocking.next(
        &worker.parker,
        number,
        mem::take(&mut listed_idle),
        &shared.cfg,
    ) {
        // The thread survives a panic that escapes the task's own boundaries,
        // such as one of a payload destructor while its failure is reported.
        // The worker runs the next task only if it ended this one without a
        // failure.
        let renewed = Panics::contain(|| {
            launch.run(move |shared, task| {
                let output = worker.run_root(
                    || Root {
                        task,
                        _proxy: Scope::install(shared.blocking_io.clone()),
                    },
                    None,
                );

                worker.cleanup();
                worker.result(output)?;
                worker.renew();
                Ok(worker)
            })
        });

        worker = renewed
            .flatten()
            .unwrap_or_else(|| Worker::ringless(shared.clone(), Parker::new()));
    }

    #[cfg(test)]
    super::tests::before_blocking_exit(&shared.blocking);
}

/// A blocking task as the root of its blocking worker, with the proxy that
/// hands its I/O to the blocking I/O worker. Destroying the root destroys the
/// task, then takes the proxy off the thread and releases the requests that
/// the task handed over, before the worker closes.
struct Root {
    /// The task, destroyed first, so the proxy also releases the I/O that its
    /// destruction registers.
    task: TaskRoot,
    /// The task's proxy, on this thread for as long as the root lives.
    _proxy: Scope,
}

impl Future for Root {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.get_mut().task).poll(cx)
    }
}

/// Count a blocking thread in [`Pool`] until it exits.
struct ThreadGuard(
    /// Blocking pool whose thread count includes this thread.
    Arc<Pool>,
);

impl Drop for ThreadGuard {
    fn drop(&mut self) {
        self.0.retire();
    }
}

/// The blocking I/O worker's thread, which runs until the runner stops it.
pub(super) struct IoWorker {
    /// The flag that ends the worker's root once set.
    stop: Arc<AtomicBool>,
    /// The worker's mailbox, through which a stop wakes its root.
    mailbox: Arc<Mailbox>,
    /// The worker's thread, taken when the worker is stopped.
    thread: Option<JoinHandle<()>>,
}

impl IoWorker {
    /// Start the blocking I/O worker of the runner of `shared` on its own
    /// thread, waiting through `parker`, the parker of `shared`'s blocking I/O
    /// mailbox, and wait until it has created its io_uring ring. The started
    /// worker reports failures through `failures`.
    ///
    /// Worker zero starts it after the other pool workers. Panics with a
    /// startup failure, after joining the thread that failed.
    pub(super) fn start(shared: &Arc<Shared>, failures: &Panicker, parker: Parker) -> Self {
        #[cfg(test)]
        let _fault = super::tests::before_blocking_io(shared);
        let stop = Arc::new(AtomicBool::new(false));
        let thread = Resident::BlockingIo(stop.clone()).start(shared, failures, parker);
        Self {
            stop,
            mailbox: shared.blocking_io.clone(),
            thread: Some(thread),
        }
    }

    /// Stop the worker, which finishes the requests it holds, and join its
    /// thread, resuming a panic that the join returns. Call once no blocking
    /// thread remains to hand it another request.
    pub(super) fn stop(mut self) {
        if let Some(panic) = self.halt() {
            resume_unwind(panic);
        }
    }

    /// Signal the worker and join it once. The signal runs no user code, so no
    /// unwind can detach the thread between its take and its join.
    fn halt(&mut self) -> Option<Panic> {
        let thread = self.thread.take()?;
        self.stop.store(true, Ordering::Release);
        let _ = self.mailbox.send(Message::WakeRoot);
        thread.join().err()
    }
}

impl Drop for IoWorker {
    fn drop(&mut self) {
        // An unwind can bypass explicit shutdown. The join's panic must
        // neither replace that unwind nor run its payload destructor.
        mem::forget(self.halt());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iouring::engine::park::tests::waiting;
    use commonware_utils::NZDuration;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        time::Duration,
    };

    /// A panic in a blocking thread's idle wait, as a failing tracing
    /// subscriber raises when the wait reports an unexpected futex error, must
    /// not end the thread with its slot, its number, and its listing still
    /// held. A ring wait that stays armed makes every park of the thread panic.
    #[test]
    fn test_blocking_thread_survives_a_panic_in_its_idle_wait() {
        let cfg = Config::new().with_blocking_keep_alive(NZDuration!(Duration::from_micros(100)));
        let pool = Pool::default();
        {
            let mut state = pool.state.lock();
            state.claim_number(0);
            state.slots = 1;
            state.threads = 1;
        }

        let parker = Parker::new();
        let unparker = parker.unparker();
        let _arm = parker.arm_ring(parker.observe());

        // The thread waits again after each failed wait, until its keep-alive
        // passes and it gives up its slot.
        let next = catch_unwind(AssertUnwindSafe(|| pool.next(&parker, 0, false, &cfg)));
        assert!(matches!(next, Ok(None)));

        // A failed park leaves its thread bit set, which a notification clears
        // before the ring bit.
        unparker.unpark();
        assert!(waiting(&unparker));

        let state = pool.state.lock();
        assert_eq!((state.slots, state.idle.len()), (0, 0));
        assert!(state.numbers.iter().all(|taken| !taken));
    }
}
