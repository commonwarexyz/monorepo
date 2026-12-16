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
//! after its pool workers and stops it once every dedicated and blocking task
//! has finished and every blocking thread has exited. The blocking I/O worker
//! is a solo worker with a ring and runs no task.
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
    /// Reserve a blocking task before its factory runs, unless the pool has
    /// closed.
    pub(super) fn reserve(self: &Arc<Self>) -> Option<Reservation> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }

        // Closing the pool under this same lock cannot miss an accepted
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

    /// Queue a reserved blocking task unless the pool has closed, and wake the
    /// most recently idle blocking thread. Without one, start a thread while
    /// fewer than the configured maximum hold slots. The task goes to whichever
    /// blocking thread takes the oldest queued task next, which may be one that
    /// finishes its task first. The caller submits once the task's factory has
    /// returned, so tasks queue in the order of these calls rather than of
    /// their reservations.
    ///
    /// Returns `Err(launch)` after unlocking if the pool has closed, without
    /// waking or starting a thread, so the caller can abort its subtree and
    /// destroy it unpolled outside any lock.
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
        tests::before_blocking_thread(&shared.blocking)?;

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
        // start_minimum listed it, before its first call, so it withdraws a
        // listing that no spawn or closure took.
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
    tests::before_blocking_exit(&shared.blocking);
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
    use super::{
        super::{tests::*, *},
        Pool, State,
    };
    use crate::{
        Blob as _, IoBuf, IoBufs, Listener as _, Network as _, ReadOptions, Runner as _,
        Storage as _, WriteOptions,
        iouring::{
            engine::{
                driver::tests::make_file,
                park::tests::waiting,
                request::{Request, SendRequest, SyncRequest},
            },
            operation::{Operation, start_sync},
        },
        utils::extract_panic_message,
    };
    use bytes::Bytes;
    use commonware_utils::{NZDuration, NZUsize, channel::oneshot, sync::MutexGuard};
    use futures::{
        FutureExt,
        future::{pending, poll_fn},
        task::waker,
    };
    use std::{
        cell::{Cell, RefCell},
        collections::HashSet,
        fs,
        io::{self, Read as _, Write as _},
        os::{fd::OwnedFd, unix::net::UnixStream},
        panic::{AssertUnwindSafe, catch_unwind, panic_any},
        ptr,
        sync::{
            Barrier,
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc,
        },
        task::Wake,
        thread::{self, ThreadId},
        time::Duration,
    };

    impl Pool {
        /// Access the locked pool for white-box tests.
        pub fn state(&self) -> MutexGuard<'_, State> {
            self.state.lock()
        }
    }

    thread_local! {
        /// Number of blocking threads this thread creates before creating one
        /// fails. The runner's thread creates the minimum blocking threads.
        static BLOCKING_FAIL_AFTER: Cell<Option<usize>> = const { Cell::new(None) };

        /// Blocking pool of the runner in which `BLOCKING_FAIL_AFTER` last failed
        /// a blocking thread's creation, kept past the runner.
        static BLOCKING_KEPT: RefCell<Option<Arc<blocking::Pool>>> = const { RefCell::new(None) };
    }

    /// Fail the creation of a blocking thread, as a failed thread creation
    /// would, when a launch fault is installed for `pool` or
    /// `BLOCKING_FAIL_AFTER` selects it. Runs under the pool's lock, which the
    /// fault state does not take.
    pub(super) fn before_blocking_thread(pool: &Arc<blocking::Pool>) -> io::Result<()> {
        let armed = BLOCKING_FAIL_AFTER.get().is_some_and(|remaining| {
            BLOCKING_FAIL_AFTER.set(remaining.checked_sub(1));
            remaining == 0
        });

        if armed {
            BLOCKING_KEPT.set(Some(pool.clone()));
        }

        if armed
            || take_worker_fault(ptr::from_ref(&**pool).cast(), |fault| {
                matches!(fault, WorkerFault::Launch)
            })
            .is_some()
        {
            return Err(io::Error::other("injected worker launch failure"));
        }

        Ok(())
    }

    /// Run a one-shot callback on a blocking thread that has given up its slot,
    /// before it exits and stops counting in `pool`.
    pub(super) fn before_blocking_exit(pool: &Arc<blocking::Pool>) {
        if let Some(WorkerFault::BeforeBlockingExit(callback)) =
            take_worker_fault(ptr::from_ref(&**pool).cast(), |fault| {
                matches!(fault, WorkerFault::BeforeBlockingExit(_))
            })
        {
            callback();
        }
    }

    /// Poll `future` with a waker that does nothing until it is ready, and return
    /// its output. Panics with `what` if it is not ready within [`TEST_TIMEOUT`].
    fn poll_until_ready<F: Future + Unpin>(future: &mut F, what: &str) -> F::Output {
        let deadline = Instant::now() + TEST_TIMEOUT;
        let mut cx = TaskContext::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(output) = Pin::new(&mut *future).poll(&mut cx) {
                return output;
            }

            assert!(Instant::now() < deadline, "{what}");
            std::hint::spin_loop();
        }
    }

    /// Wait until every blocking task has released its reservation and every
    /// blocking thread that holds a slot waits idle.
    async fn until_blocking_idle(context: &Context) {
        until_blocking(context, |state| {
            state.reservations == 0 && state.idle.len() == state.slots
        })
        .await;
    }

    /// A waker that the blocking I/O worker wakes with a receive's result. It
    /// reports the wake, holds the worker until released, if given a release, and
    /// then fails the worker, if asked to.
    struct HoldingWaker {
        /// Reports the first wake.
        woken: Mutex<Option<mpsc::Sender<()>>>,
        /// Holds the waking worker until the test sends on it or drops it.
        release: Option<Mutex<mpsc::Receiver<()>>>,
        /// Whether the wake then fails the waking worker.
        fail: bool,
    }

    impl Wake for HoldingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let Some(woken) = self.woken.lock().take() else {
                return;
            };

            let _ = woken.send(());
            if let Some(release) = &self.release {
                let _ = release.lock().recv_timeout(TEST_TIMEOUT);
            }

            assert!(!self.fail, "blocking I/O waker failed");
        }
    }

    /// On a blocking task, register a receive on a new socket and poll it with a
    /// [`HoldingWaker`], then complete it, so the blocking I/O worker wakes that
    /// waker. Returns the pending receive, the channel that reports the wake, and
    /// the release of a holding waker.
    fn wake_blocking_io(
        hold: bool,
        fail: bool,
    ) -> (Operation, mpsc::Receiver<()>, Option<mpsc::Sender<()>>) {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let (woken, waking) = mpsc::channel();
        let (release, released) = if hold {
            let (release, released) = mpsc::channel();
            (Some(release), Some(Mutex::new(released)))
        } else {
            (None, None)
        };

        let waker = Waker::from(Arc::new(HoldingWaker {
            woken: Mutex::new(Some(woken)),
            release: released,
            fail,
        }));

        // Without data, the receive cannot complete before this poll installs the
        // waker.
        let mut recv = register_recv(Arc::new(socket.into()));
        let polled = Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker));
        assert!(polled.is_pending());
        peer.write_all(b"x").unwrap();
        (recv, waking, release)
    }

    /// A waker whose destruction records whether its thread was unwinding, then
    /// fails.
    struct FailingDropWaker(Arc<Mutex<Option<bool>>>);

    // The destructor performs the callback, which Waker::noop cannot model.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for FailingDropWaker {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for FailingDropWaker {
        fn drop(&mut self) {
            *self.0.lock() = Some(thread::panicking());
            panic!("observer waker destructor failed");
        }
    }

    /// Polls an operation once more when dropped, with a waker other than its
    /// last poll's, and records whether the operation reported closure.
    struct FinalPoll(Operation, Arc<AtomicBool>);

    impl Drop for FinalPoll {
        fn drop(&mut self) {
            let polled = self
                .0
                .poll_unpin(&mut TaskContext::from_waker(Waker::noop()));

            let closed = matches!(polled, Poll::Ready(Err(Error::Closed)));
            self.1.store(closed, Ordering::SeqCst);
        }
    }

    #[test]
    fn test_blocking_reservation_before_close_remains_counted_until_release() {
        let pool = Arc::new(blocking::Pool::default());
        let holder_pool = pool.clone();
        let (reserved, reserving) = mpsc::channel();
        let (release, released) = mpsc::channel();

        let holder = thread::spawn(move || {
            let reservation = holder_pool.reserve().unwrap();
            reserved.send(()).unwrap();
            released.recv_timeout(TEST_TIMEOUT).unwrap();
            drop(reservation);
        });

        // Close only after the holder thread owns a reservation. Closure
        // refuses new reservations and keeps counting this one.
        reserving.recv_timeout(TEST_TIMEOUT).unwrap();
        pool.close();
        assert_eq!(pool.state().reservations, 1);
        assert!(pool.reserve().is_none());

        let waiting_pool = pool.clone();
        let (finished, completion) = mpsc::channel();
        let waiter = thread::spawn(move || {
            waiting_pool.wait();
            finished.send(()).unwrap();
        });

        assert!(matches!(
            completion.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        // Releasing the last reservation permits the pool wait to finish.
        release.send(()).unwrap();
        completion.recv_timeout(TEST_TIMEOUT).unwrap();
        holder.join().unwrap();
        waiter.join().unwrap();

        assert_eq!(pool.state().reservations, 0);
    }

    #[test]
    fn test_blocking_closure_before_reservation_refuses_without_counting() {
        let pool = Arc::new(blocking::Pool::default());
        pool.close();
        let holder_pool = pool.clone();
        thread::spawn(move || assert!(holder_pool.reserve().is_none()))
            .join()
            .unwrap();

        assert_eq!(pool.state().reservations, 0);
        pool.wait();
    }

    /// A blocking spawn whose factory returns after shutdown closes the
    /// blocking pool and before the supervision tree is aborted neither starts
    /// a thread nor queues its task, aborts its subtree, and drops unpolled on
    /// its caller before releasing its reservation.
    #[test]
    fn test_blocking_launch_refused_between_close_and_abort() {
        for catch in [false, true] {
            for panic_on_drop in [false, true] {
                for active_thread in [false, true] {
                    let drops = Arc::new(AtomicUsize::new(0));
                    let polled = Arc::new(AtomicBool::new(false));
                    let (release, released) = mpsc::channel();
                    let (done, finished) = mpsc::channel();
                    let (publisher_tx, publisher_rx) = mpsc::channel();
                    let active = usize::from(active_thread);

                    let runner = thread::spawn({
                        let drops = drops.clone();
                        let polled = polled.clone();
                        move || {
                            let cfg = config()
                                .with_catch_panics(catch)
                                .with_max_blocking_threads(NZU32!(1));
                            Runner::new(cfg).start(|context| {
                                let shared = context.shared.clone();
                                let sibling = context.child("sibling");
                                let sibling_tree = sibling.tree.clone();
                                BEFORE_ABORT.with(|slot| {
                                    *slot.borrow_mut() = Some(Box::new(move || {
                                        {
                                            let state = shared.blocking.state();
                                            assert!(state.closed);
                                            assert_eq!(
                                                (
                                                    state.reservations,
                                                    state.slots,
                                                    state.threads,
                                                    state.queue.len(),
                                                ),
                                                (active + 1, active, active, 0)
                                            );
                                        }
                                        assert!(!Tree::child(&sibling_tree).1);

                                        // Any attempt to start a thread for the
                                        // refused launch panics with an injected
                                        // launch failure.
                                        let _fault = inject_worker_fault(
                                            FaultKey::Blocking(Arc::downgrade(&shared.blocking)),
                                            WorkerFault::Launch,
                                        );
                                        release.send(()).unwrap();
                                        finished.recv_timeout(TEST_TIMEOUT).unwrap();
                                    }));
                                });

                                async move {
                                    if active_thread {
                                        let (started, starting) = oneshot::channel();
                                        context.child("active").shared(true).spawn(
                                            move |_| async move {
                                                started.send(()).unwrap();
                                                pending::<()>().await;
                                            },
                                        );
                                        starting.await.unwrap();
                                    }

                                    let (entered, entering) = oneshot::channel();
                                    let pool = context.shared.blocking.clone();
                                    let child = context.child("refused").shared(true);
                                    let label =
                                        Label::task(child.name.clone(), Execution::Shared(true));
                                    let running = context
                                        .shared
                                        .metrics
                                        .tasks_running
                                        .get_or_create(&label)
                                        .clone();

                                    let publisher = thread::spawn(move || {
                                        let caller = thread::current().id();
                                        let drop_pool = pool.clone();
                                        let drop_running = running.clone();
                                        let drop_count = drops.clone();
                                        let task_polled = polled.clone();
                                        let result = catch_unwind(AssertUnwindSafe(move || {
                                            child.spawn(move |inner| {
                                                let descendant = inner.child("descendant").tree;
                                                entered.send(()).unwrap();
                                                released.recv_timeout(TEST_TIMEOUT).unwrap();
                                                let guard = RefusedLaunchDrop {
                                                    caller,
                                                    descendant,
                                                    running: drop_running,
                                                    sibling: Some(sibling),
                                                    check: Some(move || {
                                                        let state = drop_pool.state();
                                                        assert_eq!(
                                                            (
                                                                state.reservations,
                                                                state.slots,
                                                                state.threads,
                                                                state.queue.len(),
                                                            ),
                                                            (active + 1, active, active, 0)
                                                        );
                                                    }),
                                                    drops: drop_count,
                                                    panic_on_drop,
                                                };
                                                async move {
                                                    let _guard = guard;
                                                    task_polled.store(true, Ordering::SeqCst);
                                                }
                                            })
                                        }));

                                        if panic_on_drop {
                                            let panic = result.err().expect(
                                                "refused launch destructor panic must reach its caller",
                                            );
                                            assert_eq!(
                                                extract_panic_message(&*panic),
                                                "refused launch destructor failed"
                                            );
                                        } else {
                                            let handle =
                                                result.expect("refused launch must return handle");
                                            assert!(matches!(
                                                handle.now_or_never(),
                                                Some(Err(Error::Closed))
                                            ));
                                        }

                                        assert_eq!(drops.load(Ordering::SeqCst), 1);
                                        assert!(!polled.load(Ordering::SeqCst));
                                        assert_eq!(running.get(), 0);
                                        {
                                            let state = pool.state();
                                            assert_eq!(
                                                (
                                                    state.reservations,
                                                    state.slots,
                                                    state.threads,
                                                    state.queue.len(),
                                                ),
                                                (active, active, active, 0)
                                            );
                                        }
                                        done.send(()).unwrap();
                                    });

                                    entering.await.unwrap();
                                    publisher_tx.send(publisher).unwrap();
                                }
                            });
                        }
                    });

                    let publisher = publisher_rx.recv_timeout(TEST_TIMEOUT).unwrap();
                    publisher.join().unwrap();
                    runner.join().unwrap();
                    assert_eq!(drops.load(Ordering::SeqCst), 1);
                    assert!(!polled.load(Ordering::SeqCst));
                }
            }
        }
    }

    #[test]
    fn test_blocking_tasks_release_their_reservations_between_spawns() {
        Runner::new(config()).start(|context| async move {
            for _ in 0..8 {
                context
                    .child("finished")
                    .shared(true)
                    .spawn(|_| async {})
                    .await
                    .unwrap();

                // Handle completion can precede the blocking worker's cleanup.
                // Wait for the reservation, released after that cleanup, before
                // checking another spawn for accumulated reservations.
                poll_fn(|cx| {
                    if context.shared.blocking.state().reservations == 0 {
                        Poll::Ready(())
                    } else {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;
            }
        });
    }

    #[test]
    fn test_concurrent_blocking_tasks_perform_storage_io() {
        let cfg = config().with_worker_threads(NZUsize!(2));
        let directory = cfg.storage_directory().clone();
        let (pool, shared) = Runner::new(cfg).start(|context| async move {
            // Hold every task until all have started, so each runs on a thread of
            // its own.
            let tasks = 8;
            let started = Arc::new(AtomicUsize::new(0));
            let handles: Vec<_> = (0..tasks as u8)
                .map(|index| {
                    let started = started.clone();
                    context
                        .child("blocking")
                        .shared(true)
                        .spawn(move |context| async move {
                            started.fetch_add(1, Ordering::SeqCst);
                            spin_until(|| started.load(Ordering::SeqCst) == tasks, "every task");
                            assert!(!Local::current().unwrap().borrow().has_driver());
                            let (blob, _) = context.open("partition", &[index]).await.unwrap();
                            for round in 0..16u64 {
                                blob.write_at(round * 8, vec![index; 8], WriteOptions::default())
                                    .await
                                    .unwrap();
                            }

                            blob.sync().await.unwrap();
                            let data = blob.read_at(8, 8, ReadOptions::default()).await.unwrap();
                            assert_eq!(data.coalesce().as_ref(), &[index; 8]);
                            thread::current().id()
                        })
                })
                .collect();

            let mut threads = HashSet::new();
            for handle in handles {
                threads.insert(handle.await.unwrap());
            }

            assert_eq!(threads.len(), tasks);
            (
                context.shared.blocking.clone(),
                Arc::downgrade(&context.shared),
            )
        });

        // Every blocking thread exited and every reservation was released, and
        // the runner's shared services, the blocking I/O worker's reference
        // included, were released before the runner returned.
        let state = pool.state();
        assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
        assert!(shared.upgrade().is_none());
        fs::remove_dir_all(directory).unwrap();
    }

    /// Dropping a blocking operation after the blocking I/O worker admits it sends
    /// a release that cancels the request and drops its descriptor.
    #[test]
    fn test_release_queued_behind_admission_retires_the_request() {
        Runner::new(config()).start(|context| async move {
            let (socket, _peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let held = fd.clone();
            context
                .child("blocking")
                .shared(true)
                .spawn(move |context| async move {
                    let recv = register_recv(fd);
                    spin_until(
                        || context.shared.pending_operations.get() == 1,
                        "the admission",
                    );

                    drop(recv);
                })
                .await
                .unwrap();

            // The released request retires and drops the socket descriptor.
            until_blocking(&context, |_| {
                Arc::strong_count(&held) == 1 && context.shared.pending_operations.get() == 0
            })
            .await;
        });
    }

    #[test]
    fn test_receive_dropped_before_its_admission_reaches_no_socket() {
        Runner::new(config()).start(|context| async move {
            context
                .child("blocking")
                .shared(true)
                .spawn(|_| async move {
                    // Hold the blocking I/O worker, so it takes the requests below
                    // in one batch and applies them over more than one turn.
                    let (_held, waking, release) = wake_blocking_io(true, false);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();

                    // Receives with a byte waiting, each dropped once the next has
                    // registered, so a turn ends between some admission and its
                    // release.
                    let mut sockets = Vec::new();
                    let mut previous = None;
                    for _ in 0..BATCH_SIZE {
                        let (socket, mut peer) = UnixStream::pair().unwrap();
                        socket.set_nonblocking(true).unwrap();
                        peer.write_all(b"x").unwrap();
                        sockets.push((socket.try_clone().unwrap(), peer));
                        drop(previous.replace(register_recv(Arc::new(socket.into()))));
                    }

                    drop(previous);
                    drop(release);

                    // A later receive completes once the worker has applied every
                    // release, and none of the dropped receives took its byte.
                    let (socket, mut peer) = UnixStream::pair().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    peer.write_all(b"x").unwrap();
                    register_recv(Arc::new(socket.into())).await.unwrap();
                    for (mut socket, _peer) in sockets {
                        assert_eq!(socket.read(&mut [0; 1]).unwrap(), 1);
                    }
                })
                .await
                .unwrap();
        });
    }

    #[test]
    fn test_escaped_operation_closes_with_its_task_and_detached_sync_survives() {
        let cfg = config();
        let directory = cfg.storage_directory().clone();
        Runner::new(cfg).start(|context| async move {
            let (socket, _peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let (recv, sync) = context
                .child("blocking")
                .shared(true)
                .spawn(move |context| async move {
                    let mut recv = register_recv(fd);
                    assert!(futures::poll!(&mut recv).is_pending());
                    let (blob, _) = context.open("partition", b"sync").await.unwrap();
                    blob.write_at(0, b"dirty", WriteOptions::default())
                        .await
                        .unwrap();

                    let sync = blob.start_sync().await;
                    (recv, sync)
                })
                .await
                .unwrap();

            // The receive that escaped its task reports closure here, on a pool
            // worker, while the detached sync outlives the task.
            assert!(matches!(recv.await, Err(Error::Closed)));
            sync.await.unwrap();
        });

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_ending_blocking_task_wakes_an_escaped_operations_observer() {
        Runner::new(config()).start(|context| async move {
            let (socket, _peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let observed = fd.clone();
            let (escaped, escaping) = oneshot::channel();
            let (end, ending) = mpsc::channel::<()>();
            let task = context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    assert!(escaped.send(register_recv(fd)).is_ok());
                    ending.recv_timeout(TEST_TIMEOUT).unwrap();
                });

            // The root waits for the receive while its task still runs, and waits
            // until the blocking I/O worker has admitted it.
            let mut recv = escaping.await.unwrap();
            let (woken, waking) = mpsc::channel();
            let waker = Waker::from(Arc::new(HoldingWaker {
                woken: Mutex::new(Some(woken)),
                release: None,
                fail: false,
            }));

            let polled = recv.poll_unpin(&mut TaskContext::from_waker(&waker));
            assert!(polled.is_pending());
            until_blocking(&context, |_| context.shared.pending_operations.get() == 1).await;

            // Ending the task sends a release for the admitted receive, and the
            // blocking I/O worker wakes its waker once it applies the release.
            end.send(()).unwrap();
            task.await.unwrap();
            waking.recv_timeout(TEST_TIMEOUT).unwrap();
            assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
            until_blocking(&context, |_| {
                Arc::strong_count(&observed) == 1 && context.shared.pending_operations.get() == 0
            })
            .await;
        });
    }

    #[test]
    fn test_shutdown_drains_writes_handed_over_by_blocking_tasks() {
        let cfg = config();
        let directory = cfg.storage_directory().clone();
        Runner::new(cfg).start(|context| async move {
            let (entered, entering) = oneshot::channel();
            context
                .child("blocking")
                .shared(true)
                .spawn(move |context| async move {
                    let (blob, _) = context.open("partition", b"late").await.unwrap();
                    for index in 0..300u64 {
                        // Dropped after registration, so the blocking I/O worker
                        // finishes it without an observer, unless it already has.
                        let write = blob.write_at(index * 7, b"durable", WriteOptions::SYNC);
                        assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                    }

                    entered.send(()).unwrap();
                    pending::<()>().await;
                });

            entering.await.unwrap();
        });

        let bytes = fs::read(
            directory
                .join("partition")
                .join(commonware_formatting::hex(b"late")),
        )
        .unwrap();
        let data = &bytes[bytes.len() - 300 * 7..];
        for chunk in data.chunks(7) {
            assert_eq!(chunk, b"durable");
        }

        fs::remove_dir_all(directory).unwrap();
    }

    /// The blocking I/O worker continues serving non-retained reads and retained
    /// writes while the runner waits for running blocking tasks after pool cleanup.
    #[test]
    fn test_blocking_task_io_works_while_the_pool_shuts_down() {
        /// Waker that signals once worker zero closes its I/O during pool cleanup.
        struct ClosingWaker(Mutex<Option<mpsc::Sender<()>>>);

        impl Wake for ClosingWaker {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                if let Some(closing) = self.0.lock().take() {
                    let _ = closing.send(());
                }
            }
        }

        let cfg = config();
        let directory = cfg.storage_directory().clone();
        let kept = Arc::new(Mutex::new(None));
        let slot = kept.clone();
        let read_outcome = Arc::new(Mutex::new(None));
        let observed = read_outcome.clone();
        Runner::new(cfg).start(|context| async move {
            let (entered, entering) = oneshot::channel();
            let (closing, closed) = mpsc::channel();
            context
                .child("blocking")
                .shared(true)
                .spawn(move |context| async move {
                    let (blob, _) = context.open("partition", b"busy").await.unwrap();
                    blob.write_at(0, b"early", WriteOptions::default())
                        .await
                        .unwrap();

                    entered.send(()).unwrap();
                    closed.recv_timeout(TEST_TIMEOUT).unwrap();
                    assert!(
                        context.shared.blocking.state().closed && context.shared.pool.is_stopped()
                    );

                    // Give a runner that stops the blocking I/O worker before
                    // waiting for blocking tasks time to close its mailbox.
                    let deadline = Instant::now() + Duration::from_millis(50);
                    while context.shared.blocking_io.is_open() && Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(1));
                    }

                    // The task is aborted, so read without yielding to confirm the
                    // blocking I/O worker still serves non-retained requests.
                    let mut read = Box::pin(blob.read_at(0, 5, ReadOptions::default()));
                    let bytes = poll_until_ready(&mut read, "the read")
                        .map(|buf| buf.coalesce().as_ref().to_vec());

                    *observed.lock() = Some(bytes);

                    // A later write is also admitted, and shutdown waits for it.
                    // The task is aborted, so it ends at its next poll.
                    let _ = blob.write_at(0, b"after", WriteOptions::SYNC).await;
                });

            entering.await.unwrap();

            // Register a silent receive on worker zero and keep it outside the
            // runner, so worker zero's cleanup wakes ClosingWaker right before
            // waiting for blocking tasks.
            let (socket, peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let mut recv = register_recv(Arc::new(socket.into()));
            let waker = Waker::from(Arc::new(ClosingWaker(Mutex::new(Some(closing)))));
            assert!(
                recv.poll_unpin(&mut TaskContext::from_waker(&waker))
                    .is_pending()
            );

            *slot.lock() = Some((recv, peer));
        });

        drop(kept);
        assert_eq!(
            read_outcome.lock().take().and_then(Result::ok).as_deref(),
            Some(b"early".as_slice()),
            "the blocking I/O worker stopped while a blocking task still ran"
        );

        let bytes = fs::read(
            directory
                .join("partition")
                .join(commonware_formatting::hex(b"busy")),
        )
        .unwrap();
        assert!(bytes.ends_with(b"after"));
        fs::remove_dir_all(directory).unwrap();
    }

    /// Runner shutdown handles a completed blocking task with an escaped receive,
    /// active blocking tasks with live receives and dropped sync writes, and
    /// queued blocking tasks behind the thread limit at the same time.
    #[test]
    fn test_blocking_io_across_shutdown() {
        let cfg = config()
            .with_worker_threads(NZUsize!(2))
            .with_max_blocking_threads(NZU32!(2));

        let directory = cfg.storage_directory().clone();
        let drops = Arc::new(AtomicUsize::new(0));
        let queued_drops = drops.clone();
        let (socket, _peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let fd: Arc<OwnedFd> = Arc::new(socket.into());
        let (pool, shared) = Runner::new(cfg).start(move |context| async move {
            // One task finishes before shutdown, leaving an escaped receive and a
            // dropped sync write behind.
            let completed_fd = fd.clone();
            let (escaped_tx, escaped_rx) = oneshot::channel();
            context
                .child("completed")
                .shared(true)
                .spawn(move |context| async move {
                    let (blob, _) = context.open("partition", b"completed").await.unwrap();
                    blob.write_at(0, b"done", WriteOptions::default())
                        .await
                        .unwrap();

                    let write = blob.write_at(0, b"sync0", WriteOptions::SYNC);
                    assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                    drop(register_recv(completed_fd.clone()));
                    assert!(escaped_tx.send(register_recv(completed_fd)).is_ok());
                })
                .await
                .unwrap();

            assert!(matches!(
                escaped_rx.await.unwrap().await,
                Err(Error::Closed)
            ));

            // Two tasks occupy both blocking threads during shutdown, one with a
            // live receive and a dropped sync write in flight.
            let (active_entered, active_entering) = oneshot::channel();
            let active_fd = fd.clone();
            context
                .child("active")
                .shared(true)
                .spawn(move |context| async move {
                    let (blob, _) = context.open("partition", b"active").await.unwrap();
                    blob.write_at(0, b"live", WriteOptions::default())
                        .await
                        .unwrap();

                    let write = blob.write_at(0, b"sync1", WriteOptions::SYNC);
                    assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                    let _recv = register_recv(active_fd);
                    active_entered.send(()).unwrap();
                    pending::<()>().await;
                });

            let (holder_entered, holder_entering) = oneshot::channel();
            context
                .child("holder")
                .shared(true)
                .spawn(move |_| async move {
                    holder_entered.send(()).unwrap();
                    pending::<()>().await;
                });

            active_entering.await.unwrap();
            holder_entering.await.unwrap();

            // More tasks wait in the blocking queue when shutdown begins.
            for _ in 0..64 {
                let payload = DropCount(queued_drops.clone());
                context
                    .child("queued")
                    .shared(true)
                    .spawn(move |_| async move {
                        let _payload = payload;
                        pending::<()>().await;
                    });
            }

            assert_eq!(context.shared.blocking.state().queue.len(), 64);
            (
                context.shared.blocking.clone(),
                Arc::downgrade(&context.shared),
            )
        });

        assert_eq!(drops.load(Ordering::SeqCst), 64);
        let state = pool.state();
        assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
        assert!(state.idle.is_empty() && state.queue.is_empty());
        assert!(shared.upgrade().is_none());

        for (name, expected) in [(b"completed".as_slice(), b"sync0"), (b"active", b"sync1")] {
            let bytes = fs::read(
                directory
                    .join("partition")
                    .join(commonware_formatting::hex(name)),
            )
            .unwrap();
            assert!(bytes.ends_with(expected));
        }

        fs::remove_dir_all(directory).unwrap();
    }

    /// A first failure of the blocking I/O worker during shutdown cleanup, after
    /// the root and every blocking task have ended, still fails the runner even
    /// when task panics are caught.
    #[test]
    fn test_blocking_io_worker_cleanup_failure_fails_the_runner() {
        /// Waker that registers a second receive on the blocking I/O worker itself,
        /// with a panicking observer that only cleanup closure wakes.
        struct Register(mpsc::Sender<(Operation, UnixStream)>);

        impl Wake for Register {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                let (socket, peer) = UnixStream::pair().unwrap();
                socket.set_nonblocking(true).unwrap();
                let (woken, _) = mpsc::channel();
                let waker = Waker::from(Arc::new(HoldingWaker {
                    woken: Mutex::new(Some(woken)),
                    release: None,
                    fail: true,
                }));

                let mut recv = register_recv(Arc::new(socket.into()));
                assert!(
                    recv.poll_unpin(&mut TaskContext::from_waker(&waker))
                        .is_pending()
                );

                assert!(self.0.send((recv, peer)).is_ok());
            }
        }

        // Keep the second receive and its peer outside the runner so only driver
        // closure during blocking::IoWorker::stop wakes its failing observer.
        let kept = Arc::new(Mutex::new(None));
        let slot = kept.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_catch_panics(true)).start(|context| async move {
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(move |_| async move {
                        let (send, signal) = mpsc::channel();
                        let waker = Waker::from(Arc::new(Register(send)));
                        let (socket, mut peer) = UnixStream::pair().unwrap();
                        socket.set_nonblocking(true).unwrap();
                        let mut recv = register_recv(Arc::new(socket.into()));
                        assert!(
                            recv.poll_unpin(&mut TaskContext::from_waker(&waker))
                                .is_pending()
                        );

                        peer.write_all(b"x").unwrap();
                        *slot.lock() = Some(signal.recv_timeout(TEST_TIMEOUT).unwrap());
                    })
                    .await
                    .unwrap();

                42
            })
        }));

        let panic = result.expect_err("a blocking I/O worker cleanup failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
        let (recv, _peer) = kept.lock().take().unwrap();
        assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
    }

    /// A failed blocking I/O worker admits writes already taken into its inbox
    /// before writes still queued in its mailbox, and in send order within each.
    /// It also finishes a queued resize and detached sync.
    #[test]
    fn test_failed_blocking_io_worker_finishes_queued_writes_in_send_order() {
        // One storage request in flight, so writes to one offset land in the order
        // the worker admits them.
        let cfg = config()
            .with_catch_panics(true)
            .with_storage_queue_depth(NZU32!(1));

        let directory = cfg.storage_directory().clone();
        let partition = directory.join("partition");
        let sized_path = partition.join(commonware_formatting::hex(b"sized"));
        let task_path = sized_path.clone();

        // Keep the detached sync's handle outside the runner, whose failure aborts
        // the task.
        let (synced, syncing) = mpsc::channel();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(cfg).start(|context| async move {
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(move |context| async move {
                        let (blob, _) = context.open("partition", b"queued").await.unwrap();
                        let (sized, _) = context.open("partition", b"sized").await.unwrap();
                        let header_len = fs::metadata(&task_path).unwrap().len();

                        // Hold the worker once so it takes the next batch together.
                        let (_held, waking, release) = wake_blocking_io(true, false);
                        waking.recv_timeout(TEST_TIMEOUT).unwrap();

                        // Fill more than one turn's batch: a stale forward whose
                        // drop pauses and then fails the worker, padding up to
                        // BATCH_SIZE, and an older write that stays in the taken
                        // inbox across that pause.
                        let mailbox = &context.shared.blocking_io;
                        let (woken, failing) = mpsc::channel();
                        let (fail, failed) = mpsc::channel::<()>();
                        let waker = Waker::from(Arc::new(HoldingWaker {
                            woken: Mutex::new(Some(woken)),
                            release: Some(Mutex::new(failed)),
                            fail: true,
                        }));

                        let (sender, mut receiver) = oneshot::channel();
                        assert!(
                            receiver
                                .poll_unpin(&mut TaskContext::from_waker(&waker))
                                .is_pending()
                        );

                        assert!(
                            mailbox
                                .send(Message::Forward(stale_waiter(), sender))
                                .is_ok()
                        );

                        for _ in 1..BATCH_SIZE {
                            assert!(mailbox.send(Message::Cancel(stale_waiter())).is_ok());
                        }

                        assert!(
                            blob.write_at(0, b"older", WriteOptions::default())
                                .now_or_never()
                                .is_none()
                        );

                        // Let the worker take the batch, apply BATCH_SIZE messages,
                        // and pause in the failing waker with the older write still
                        // in its inbox.
                        drop(release);
                        failing.recv_timeout(TEST_TIMEOUT).unwrap();
                        assert!(!mailbox.has_mail());

                        // Queue two distinguishable writes, a discarded read, a
                        // resize, and a detached sync in the mailbox behind the
                        // paused worker, then fail it.
                        for data in [b"after", b"newer"] {
                            let write = blob.write_at(0, data, WriteOptions::default());
                            assert!(write.now_or_never().is_none());
                        }

                        let read = blob.read_at(0, 5, ReadOptions::default());
                        assert!(read.now_or_never().is_none());
                        assert!(sized.resize(12345).now_or_never().is_none());
                        synced.send((header_len, blob.start_sync().await)).unwrap();
                        drop(fail);
                        pending::<()>().await;
                    });

                pending::<()>().await;
            })
        }));

        let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));

        // The failed worker's cleanup admitted the write left in its inbox before
        // the writes queued in its mailbox, and those mailbox writes in send order.
        let bytes = fs::read(partition.join(commonware_formatting::hex(b"queued"))).unwrap();
        assert_eq!(&bytes[bytes.len() - 5..], b"newer");

        // It also finished the resize and the sync.
        let (header_len, sync) = syncing.recv_timeout(TEST_TIMEOUT).unwrap();
        let sized_len = fs::metadata(&sized_path).unwrap().len();
        assert_eq!(sized_len, header_len + 12345);
        assert!(matches!(sync.now_or_never(), Some(Ok(()))));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_failed_blocking_io_worker_destroys_a_discarded_request_and_its_observer_separately() {
        /// Bytes whose destruction is recorded, then fails.
        struct FailingBytes(Arc<AtomicBool>);

        impl AsRef<[u8]> for FailingBytes {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        impl Drop for FailingBytes {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
                panic!("discarded request destructor failed");
            }
        }

        /// A waker that counts its wakes and fails each.
        #[derive(Default)]
        struct FailingWaker(AtomicUsize);

        impl Wake for FailingWaker {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
                panic!("discarded observer waker failed");
            }
        }

        // The send outlives its task, which the failure aborts, so its observer
        // still has a receiver to wake when the worker's cleanup destroys it.
        let waker = Arc::new(FailingWaker::default());
        let kept = Arc::new(Mutex::new(None));
        let destroyed = Arc::new(AtomicBool::new(false));
        let result = catch_unwind(AssertUnwindSafe(|| {
            let waker = waker.clone();
            let kept = kept.clone();
            let destroyed = destroyed.clone();
            Runner::new(config().with_catch_panics(true)).start(|context| async move {
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(move |_| async move {
                        let (_recv, waking, release) = wake_blocking_io(true, true);
                        waking.recv_timeout(TEST_TIMEOUT).unwrap();

                        // The worker is held, so this send queues in its mailbox,
                        // and its failure discards the send before it takes it.
                        let (socket, _peer) = UnixStream::pair().unwrap();
                        let bytes = Bytes::from_owner(FailingBytes(destroyed));
                        let bufs = IoBufs::from(IoBuf::from(bytes));
                        let mut send = Operation::register(Request::Send(SendRequest {
                            fd: Arc::new(socket.into()),
                            write: bufs.into(),
                            deadline: None,
                        }));

                        let waker = Waker::from(waker);
                        let polled = Pin::new(&mut send).poll(&mut TaskContext::from_waker(&waker));
                        assert!(polled.is_pending());
                        *kept.lock() = Some(send);
                        drop(release);
                        pending::<()>().await;
                    });

                pending::<()>().await;
            })
        }));

        let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));

        // Destroying the request failed, and destroying its observer still woke the
        // send, outside that failure's unwind.
        assert!(destroyed.load(Ordering::SeqCst));
        assert_eq!(waker.0.load(Ordering::SeqCst), 1);
        drop(kept);
    }

    /// Discarded proxy messages are destroyed outside any borrow of `Local`, and a
    /// queued release for a discarded admission is dropped without panicking.
    #[test]
    fn test_failed_blocking_io_worker_disposes_discarded_proxy_messages_unborrowed() {
        // Bytes whose destructor mutably borrows the closing worker's Local.
        struct BorrowBytes(Arc<AtomicBool>);

        impl AsRef<[u8]> for BorrowBytes {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        impl Drop for BorrowBytes {
            fn drop(&mut self) {
                Local::with_current(|local| {
                    assert!(local.expect("worker TLS must stay installed").is_closing());
                });
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // A waker whose wake mutably borrows the closing worker's Local.
        struct BorrowWaker(Arc<AtomicBool>);

        impl Wake for BorrowWaker {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                Local::with_current(|local| {
                    assert!(local.expect("worker TLS must stay installed").is_closing());
                });
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let kept = Arc::new(Mutex::new(None));
        let destroyed = Arc::new(AtomicBool::new(false));
        let woken = Arc::new(AtomicBool::new(false));
        let result = catch_unwind(AssertUnwindSafe(|| {
            let kept = kept.clone();
            let destroyed = destroyed.clone();
            let woken = woken.clone();
            Runner::new(config().with_catch_panics(true)).start(|context| async move {
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(move |_| async move {
                        let (_recv, waking, release) = wake_blocking_io(true, true);
                        waking.recv_timeout(TEST_TIMEOUT).unwrap();

                        // Queue a non-retained send whose request destructor and
                        // observer waker both borrow Local mutably on disposal.
                        let (socket, _peer) = UnixStream::pair().unwrap();
                        let bytes = Bytes::from_owner(BorrowBytes(destroyed));
                        let bufs = IoBufs::from(IoBuf::from(bytes));
                        let mut send = Operation::register(Request::Send(SendRequest {
                            fd: Arc::new(socket.into()),
                            write: bufs.into(),
                            deadline: None,
                        }));

                        let waker = Waker::from(Arc::new(BorrowWaker(woken)));
                        let polled = Pin::new(&mut send).poll(&mut TaskContext::from_waker(&waker));
                        assert!(polled.is_pending());
                        *kept.lock() = Some(send);

                        // Also queue a non-retained send and immediately drop it so
                        // both its admission and its ticket release wait in the
                        // mailbox behind the paused worker.
                        let (other, _other_peer) = UnixStream::pair().unwrap();
                        let dropped = Operation::register(Request::Send(SendRequest {
                            fd: Arc::new(other.into()),
                            write: IoBufs::from(IoBuf::from(b"y".as_slice())).into(),
                            deadline: None,
                        }));

                        drop(dropped);
                        drop(release);
                        pending::<()>().await;
                    });

                pending::<()>().await;
            })
        }));

        let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
        assert!(destroyed.load(Ordering::SeqCst));
        assert!(woken.load(Ordering::SeqCst));
        drop(kept);
    }

    /// A failed blocking I/O worker reports its drive failure before waiting for
    /// retained operations to finish during cleanup, so the root does not wait for
    /// an unbounded retained sync before learning of the failure.
    #[test]
    fn test_failed_blocking_io_worker_reports_before_its_cleanup_finishes() {
        /// Signals when the runner's root is interrupted and dropped.
        struct SignalOnDrop(mpsc::Sender<()>);

        impl Drop for SignalOnDrop {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }

        // Hold the file's permit so a retained sync blocks blocking I/O cleanup
        // until the root is interrupted or the fallback timeout elapses.
        let (directory, file) = make_file("report_before_cleanup");
        let permit = file.gate().clone().try_lock_owned().unwrap();
        let (armed, arming) = mpsc::channel::<()>();
        let (ended, ending) = mpsc::channel::<()>();
        let holder = thread::spawn(move || {
            let _ = arming.recv_timeout(TEST_TIMEOUT);
            let reported = ending.recv_timeout(TEST_TIMEOUT).is_ok();
            drop(permit);
            reported
        });

        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_catch_panics(true)).start(|context| async move {
                let _notify = SignalOnDrop(ended);
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(move |_| async move {
                        let sync = start_sync(SyncRequest::new(file));
                        let (_recv, waking, _) = wake_blocking_io(false, true);
                        waking.recv_timeout(TEST_TIMEOUT).unwrap();
                        let _ = armed.send(());
                        pending::<()>().await;
                        drop(sync);
                    });

                pending::<()>().await;
            })
        }));

        let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
        assert!(
            holder.join().unwrap(),
            "the root learned of the failure only after the worker's cleanup"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_runner_waits_for_the_blocking_io_worker() {
        let (metadata, received) = mpsc::channel();
        let runner = thread::spawn(move || {
            Runner::new(config()).start(|context| async move {
                // The blocking I/O worker stays held in a wake after the task ends.
                let release = context
                    .child("blocking")
                    .shared(true)
                    .spawn(move |_| async move {
                        let (recv, waking, release) = wake_blocking_io(true, false);
                        waking.recv_timeout(TEST_TIMEOUT).unwrap();
                        drop(recv);
                        release
                    })
                    .await
                    .unwrap();

                metadata
                    .send((
                        release,
                        context.shared.blocking.clone(),
                        Arc::downgrade(&context.shared),
                    ))
                    .unwrap();
            });
        });

        // Every task and blocking thread is gone, but the runner cannot return
        // while the blocking I/O worker lives.
        let (release, pool, shared) = received.recv_timeout(TEST_TIMEOUT).unwrap();
        spin_until(
            || {
                let state = pool.state();
                state.closed && state.reservations == 0 && state.threads == 0
            },
            "the blocking threads' exit",
        );

        thread::sleep(Duration::from_millis(50));
        assert!(!runner.is_finished());
        assert!(shared.upgrade().is_some());

        drop(release);
        runner.join().unwrap();
        assert!(shared.upgrade().is_none());
    }

    #[test]
    fn test_failed_blocking_io_worker_closes_blocking_tasks_io() {
        let cfg = config().with_catch_panics(true);
        let directory = cfg.storage_directory().clone();
        let (observed, observe) = mpsc::channel();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(cfg).start(|context| async move {
                // A blocking task that makes its first request only once the
                // blocking I/O worker has failed.
                let (socket, _peer) = UnixStream::pair().unwrap();
                socket.set_nonblocking(true).unwrap();
                let fd: Arc<OwnedFd> = Arc::new(socket.into());
                let (go, going) = mpsc::channel::<()>();
                let (entered, entering) = oneshot::channel();
                context
                    .child("late")
                    .shared(true)
                    .spawn(move |_| async move {
                        entered.send(()).unwrap();
                        going.recv_timeout(TEST_TIMEOUT).unwrap();
                        let recv = register_recv(fd);
                        let closed = matches!(recv.now_or_never(), Some(Err(Error::Closed)));
                        observed.send(closed).unwrap();
                    });

                entering.await.unwrap();

                // Another blocking task fails the blocking I/O worker, and lets the
                // first make its request once the worker has closed.
                context
                    .child("failing")
                    .shared(true)
                    .spawn(move |context| async move {
                        // A blob with a write to sync, and receives that wait.
                        let (blob, _) = context.open("partition", b"failing").await.unwrap();
                        blob.write_at(0, b"dirty", WriteOptions::default())
                            .await
                            .unwrap();

                        let mut waiting = Vec::new();
                        for _ in 0..2 {
                            let (socket, peer) = UnixStream::pair().unwrap();
                            socket.set_nonblocking(true).unwrap();
                            waiting.push((register_recv(Arc::new(socket.into())), peer));
                        }

                        // The failed worker closes its mailbox and the receives it
                        // observed, and dropping the other is harmless. Polling
                        // without awaiting keeps the task from yielding to the
                        // abort that the failure starts.
                        let (_recv, _waking, _) = wake_blocking_io(false, true);
                        let (mut closed, _peer) = waiting.pop().unwrap();
                        let result = poll_until_ready(&mut closed, "the failed worker's closure");
                        assert!(matches!(result, Err(Error::Closed)));
                        drop(waiting);
                        spin_until(
                            || !context.shared.blocking_io.is_open(),
                            "the failed worker's closed mailbox",
                        );

                        // Requests and syncs now report closure at once.
                        let (socket, _peer) = UnixStream::pair().unwrap();
                        let recv = register_recv(Arc::new(socket.into()));
                        assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
                        let synced = blob.start_sync().await.now_or_never();
                        assert!(matches!(synced, Some(Err(Error::Closed))));

                        go.send(()).unwrap();
                        pending::<()>().await;
                    });

                pending::<()>().await;
            })
        }));

        let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
        assert!(observe.recv_timeout(TEST_TIMEOUT).unwrap());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_released_ticket_reports_closure_before_the_worker_applies_it() {
        Runner::new(config()).start(|context| async move {
            let (socket, _peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let observed = fd.clone();
            let (recv, held, release) = context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    // Hold the blocking I/O worker, so it applies no release until
                    // it is let go.
                    let (held, waking, release) = wake_blocking_io(true, false);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();

                    // A receive that escapes the task.
                    let mut recv = register_recv(fd);
                    assert!(futures::poll!(&mut recv).is_pending());
                    (recv, held, release)
                })
                .await
                .unwrap();

            // The task's end released the receive's ticket, which reports
            // closure at once, while the held worker has not applied the
            // release. The handle can complete before the blocking worker
            // closes.
            until_blocking(&context, |state| state.reservations == 0).await;
            let mut recv = recv;
            assert!(matches!(
                futures::poll!(&mut recv),
                Poll::Ready(Err(Error::Closed))
            ));

            drop(release);
            drop(held);

            // The release flag set when the task ended retires the receive and its
            // socket at admission, before the worker stages it.
            until_blocking(&context, |_| Arc::strong_count(&observed) == 1).await;
        });
    }

    #[test]
    fn test_escaped_operation_discards_a_result_that_arrived_unobserved() {
        Runner::new(config()).start(|context| async move {
            let (recv, _waking) = context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    // Wait until the result is in the operation's channel.
                    let (recv, waking, _) = wake_blocking_io(false, false);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();
                    (recv, waking)
                })
                .await
                .unwrap();

            // The task ended before the result was observed, so the operation
            // reports closure, as one registered on a worker that closes does.
            // The handle can complete before the blocking worker closes.
            until_blocking(&context, |state| state.reservations == 0).await;
            assert!(matches!(recv.await, Err(Error::Closed)));
        });
    }

    /// A blocking task that panics drops its pending operations during the unwind,
    /// which destroys the wakers that observe them. A panic of such a waker's
    /// destructor must not abort the process.
    #[test]
    fn test_blocking_task_unwind_contains_a_pending_operations_waker_destructor() {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            let unwinding = Arc::new(Mutex::new(None));
            let observed = unwinding.clone();
            let task = context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    // Hold the blocking I/O worker until the unwind has dropped
                    // the receive below, so only this thread destroys its waker.
                    let (_held, waking, _release) = wake_blocking_io(true, false);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();

                    let (socket, _peer) = UnixStream::pair().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    let mut recv = register_recv(Arc::new(socket.into()));

                    // Only the receive's channel holds the waker once the poll
                    // returns.
                    let waker = Waker::from(Arc::new(FailingDropWaker(observed)));
                    let polled = Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker));
                    assert!(polled.is_pending());
                    drop(waker);
                    panic!("blocking task panicked");
                });

            // The task's unwind dropped the receive, and with it the waker.
            assert!(matches!(task.await, Err(Error::Exited)));
            assert_eq!(*unwinding.lock(), Some(true));
        });
    }

    /// A destructor that polls a pending operation during its blocking task's
    /// unwind replaces the waker of the task's poll in the operation's channel,
    /// which destroys that waker. A panic of its destructor must not abort the
    /// process.
    #[test]
    fn test_blocking_task_unwind_contains_a_replaced_waker_destructor() {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            let unwinding = Arc::new(Mutex::new(None));
            let observed = unwinding.clone();
            let closed = Arc::new(AtomicBool::new(false));
            let reported = closed.clone();
            let task = context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    let (socket, _peer) = UnixStream::pair().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    let mut recv = register_recv(Arc::new(socket.into()));
                    let waker = Waker::from(Arc::new(FailingDropWaker(observed)));
                    let polled = Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker));
                    assert!(polled.is_pending());
                    drop(waker);

                    // The unwind polls the receive before the peer closes.
                    let _poll = FinalPoll(recv, reported);
                    panic!("blocking task panicked");
                });

            // The contained failure released the receive, which reported closure.
            assert!(matches!(task.await, Err(Error::Exited)));
            assert_eq!(*unwinding.lock(), Some(true));
            assert!(closed.load(Ordering::SeqCst));
        });
    }

    /// An operation that escaped its blocking task destroys the waker its channel
    /// holds when polled after the task has ended. A poll during an unwind, as a
    /// destructor makes, must not abort the process when that waker's destructor
    /// panics.
    #[test]
    fn test_escaped_operation_polled_during_an_unwind_contains_its_waker_destructor() {
        let unwinding = Arc::new(Mutex::new(None));
        let observed = unwinding.clone();
        let (recv, _peer) = Runner::new(config()).start(|context| async move {
            context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    let (socket, peer) = UnixStream::pair().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    let mut recv = register_recv(Arc::new(socket.into()));
                    let waker = Waker::from(Arc::new(FailingDropWaker(observed)));
                    let polled = Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker));
                    assert!(polled.is_pending());
                    (recv, peer)
                })
                .await
                .unwrap()
        });

        // The end of the task released the receive, and its channel still holds
        // the waker.
        assert_eq!(*unwinding.lock(), None);
        let closed = Arc::new(AtomicBool::new(false));
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _poll = FinalPoll(recv, closed.clone());
            panic!("unwinding");
        }))
        .unwrap_err();

        assert_eq!(extract_panic_message(&*panic), "unwinding");
        assert_eq!(*unwinding.lock(), Some(true));
        assert!(closed.load(Ordering::SeqCst));
    }

    #[test]
    fn test_reused_blocking_thread_closes_registrations_of_earlier_tasks() {
        let cfg = config();
        let directory = cfg.storage_directory().clone();
        Runner::new(cfg).start(|context| async move {
            // The first task leaves a pending accept, a pending sleep, and a clone
            // of its root's waker behind.
            let (first, accept, sleep, root_waker) = context
                .child("first")
                .shared(true)
                .spawn(|context| async move {
                    assert!(!Local::current().unwrap().borrow().has_driver());
                    let mut listener = context.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
                    let mut accept = async move { listener.accept().await.map(|_| ()) }.boxed();
                    let mut sleep = context.sleep(Duration::from_secs(60)).boxed();
                    assert!(futures::poll!(&mut accept).is_pending());
                    assert!(futures::poll!(&mut sleep).is_pending());
                    let root_waker = poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;
                    (thread::current().id(), accept, sleep, root_waker)
                })
                .await
                .unwrap();

            until_blocking_idle(&context).await;

            // The next task runs on the same thread. The first task's accept
            // reports closure, since destroying the first root released it,
            // rather than reach the second root's proxy.
            let second = context
                .child("second")
                .shared(true)
                .spawn(move |context| async move {
                    assert!(!Local::current().unwrap().borrow().has_driver());

                    // The first root's waker cannot mark this root ready, although
                    // the worker waits on the same word.
                    poll_fn(|cx| {
                        assert!(!root_waker.will_wake(cx.waker()));
                        root_waker.wake_by_ref();
                        assert!(!Local::current().unwrap().borrow().is_ready());
                        Poll::Ready(())
                    })
                    .await;

                    let (mut accept, mut sleep) = (accept, sleep);
                    assert!(matches!(futures::poll!(&mut accept), Poll::Ready(Err(_))));

                    // The first task's sleep, polled with this root's waker, finds
                    // its timers closed and cannot complete before its deadline.
                    let polled = poll_fn(|cx| {
                        Poll::Ready(catch_unwind(AssertUnwindSafe(|| sleep.poll_unpin(cx))))
                    })
                    .await;
                    assert!(polled.is_err());

                    // The renewed worker's new timers serve this task's sleeps,
                    // and its root's proxy hands the task's I/O to the blocking
                    // I/O worker.
                    let (blob, _) = context.open("partition", b"second").await.unwrap();
                    blob.write_at(0, b"second", WriteOptions::SYNC)
                        .await
                        .unwrap();

                    context.sleep(Duration::from_millis(1)).await;
                    thread::current().id()
                })
                .await
                .unwrap();

            assert_eq!(first, second);
            until_blocking_idle(&context).await;
            let state = context.shared.blocking.state();
            assert_eq!((state.slots, state.threads), (1, 1));
        });

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_blocking_io_worker_finishes_writes_of_ended_tasks() {
        let cfg = config();
        let directory = cfg.storage_directory().clone();
        let partition = directory.join("partition");
        Runner::new(cfg).start(|context| async move {
            let mut threads = HashSet::new();
            for round in 0..4u8 {
                let (thread, release, write) = context
                    .child("durable")
                    .shared(true)
                    .spawn(move |context| async move {
                        let (blob, _) = context.open("partition", &[round]).await.unwrap();

                        // Hold the blocking I/O worker, so it admits the write only
                        // once the task has ended.
                        let (_held, waking, release) = wake_blocking_io(true, false);
                        waking.recv_timeout(TEST_TIMEOUT).unwrap();

                        // Register the write, then drop it or let it escape, so the
                        // worker admits it released by its drop or by the end of
                        // the task.
                        let mut write = Box::pin(async move {
                            blob.write_at(0, b"durable", WriteOptions::SYNC).await
                        });

                        assert!(futures::poll!(&mut write).is_pending());
                        let write = (round % 2 == 1).then_some(write);
                        (thread::current().id(), release, write)
                    })
                    .await
                    .unwrap();

                threads.insert(thread);
                until_blocking_idle(&context).await;
                drop(release);

                // An escaped write reports closure, while its I/O continues.
                if let Some(write) = write {
                    assert!(write.await.is_err());
                }
            }

            assert_eq!(threads.len(), 1);
        });

        // Shutdown waited for every write.
        for round in 0..4u8 {
            let bytes = fs::read(partition.join(commonware_formatting::hex(&[round]))).unwrap();
            assert!(bytes.ends_with(b"durable"));
        }

        fs::remove_dir_all(directory).unwrap();
    }

    /// A blocking thread woken while still listed idle withdraws its idle entry
    /// once it takes a task queued without popping it from the idle list.
    #[test]
    fn test_blocking_thread_that_takes_a_task_while_listed_withdraws() {
        Runner::new(config()).start(|context| async move {
            // One blocking thread, waiting idle.
            context
                .child("first")
                .shared(true)
                .spawn(|_| async {})
                .await
                .unwrap();

            until_blocking_idle(&context).await;

            // Queue a task without taking the thread from the idle list, as a spawn
            // that took another thread leaves it, and wake the thread, as its
            // keep-alive or a late notification does.
            let pool = &context.shared.blocking;
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel::<()>();
            let launch = Launch {
                task: Box::pin(async move {
                    entered.send(()).unwrap();
                    released.recv_timeout(TEST_TIMEOUT).unwrap();
                }),
                shared: context.shared.clone(),
                reservation: pool.reserve().unwrap(),
            };

            {
                let mut state = pool.state();
                assert_eq!(state.idle.len(), 1);
                state.queue.push_back(launch);
                state.idle[0].unpark();
            }

            // The thread runs the task, so it is no longer listed idle.
            entering.await.unwrap();
            assert!(pool.state().idle.is_empty());
            release.send(()).unwrap();
            until_blocking_idle(&context).await;
        });
    }

    #[test]
    fn test_blocking_spawn_wakes_the_most_recently_idle_thread() {
        Runner::new(config()).start(|context| async move {
            // Hold two blocking tasks, so each runs on a thread of its own.
            let mut held = Vec::new();
            for _ in 0..2 {
                let (entered, entering) = oneshot::channel();
                let (release, released) = mpsc::channel::<()>();
                let handle = context
                    .child("held")
                    .shared(true)
                    .spawn(move |_| async move {
                        entered.send(()).unwrap();
                        released.recv_timeout(TEST_TIMEOUT).unwrap();
                        thread::current().id()
                    });

                entering.await.unwrap();
                held.push((release, handle));
            }

            // Release them in order, so the second thread becomes idle last.
            let mut threads = Vec::new();
            for (idle, (release, handle)) in (1..).zip(held) {
                release.send(()).unwrap();
                threads.push(handle.await.unwrap());
                until_blocking(&context, |state| state.idle.len() == idle).await;
            }

            assert_ne!(threads[0], threads[1]);

            let next = context
                .child("next")
                .shared(true)
                .spawn(|_| async { thread::current().id() })
                .await
                .unwrap();

            assert_eq!(next, threads[1]);
        });
    }

    /// Queued blocking tasks run in submission order when min equals max, and an
    /// aborted queued task stays pending with its captures intact until a thread
    /// takes and discards it without polling its future.
    #[test]
    fn test_blocking_tasks_beyond_the_limit_run_in_submission_order() {
        let cfg = config()
            .with_min_blocking_threads(1)
            .with_max_blocking_threads(NZU32!(1));

        Runner::new(cfg).start(|context| async move {
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel::<()>();
            let first = context
                .child("first")
                .shared(true)
                .spawn(move |_| async move {
                    entered.send(()).unwrap();
                    released.recv_timeout(TEST_TIMEOUT).unwrap();
                    thread::current().id()
                });

            entering.await.unwrap();

            let order = Arc::new(Mutex::new(Vec::new()));
            let spawn_queued = |index| {
                let order = order.clone();
                context
                    .child("queued")
                    .shared(true)
                    .spawn(move |_| async move {
                        order.lock().push(index);
                        thread::current().id()
                    })
            };

            let first_queued = spawn_queued(0);
            let drops = Arc::new(AtomicUsize::new(0));
            let capture = DropCount(drops.clone());
            let polled = Arc::new(AtomicBool::new(false));
            let ran = polled.clone();
            let mut aborted = context
                .child("aborted")
                .shared(true)
                .spawn(move |_| async move {
                    let _capture = capture;
                    ran.store(true, Ordering::SeqCst);
                });

            let second_queued = spawn_queued(1);
            let third_queued = spawn_queued(2);
            aborted.abort();

            // A dedicated task does not wait for the occupied blocking thread.
            context
                .child("dedicated")
                .dedicated()
                .spawn(|_| async {})
                .await
                .unwrap();

            // While the only blocking thread is occupied, the aborted queued task
            // stays pending and keeps its captures alive.
            assert!(futures::poll!(&mut aborted).is_pending());
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            {
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.threads, state.queue.len()), (1, 1, 4));
            }

            release.send(()).unwrap();
            let thread = first.await.unwrap();
            assert!(matches!(aborted.await, Err(Error::Closed)));
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert!(!polled.load(Ordering::SeqCst));
            for handle in [first_queued, second_queued, third_queued] {
                assert_eq!(handle.await.unwrap(), thread);
            }

            assert_eq!(*order.lock(), [0, 1, 2]);
        });
    }

    #[test]
    fn test_idle_blocking_thread_exits_after_its_keep_alive() {
        let keep_alive = Duration::from_millis(20);
        let cfg = config().with_blocking_keep_alive(NZDuration!(keep_alive));
        Runner::new(cfg).start(|context| async move {
            let mut threads = HashSet::new();
            for _ in 0..2 {
                let (thread, last_busy) = context
                    .child("blocking")
                    .shared(true)
                    .spawn(|_| async { (thread::current().id(), Instant::now()) })
                    .await
                    .unwrap();

                threads.insert(thread);

                // The thread exits only once it has waited idle for its keep-alive.
                until_blocking(&context, |state| {
                    state.reservations == 0 && state.threads == 0
                })
                .await;
                let elapsed = last_busy.elapsed();
                assert!(
                    elapsed >= keep_alive,
                    "idle blocking thread exited after {elapsed:?}, before {keep_alive:?}"
                );

                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.idle.len()), (0, 0));
            }

            // Each task found no idle thread and started one.
            assert_eq!(threads.len(), 2);
        });
    }

    /// Thread-local values on a blocking thread persist across tasks without
    /// dropping between them, and their destructors run with no worker installed
    /// once the thread exits.
    #[test]
    fn test_blocking_thread_tls_persists_across_tasks_and_drops_on_thread_exit() {
        /// Records the exiting thread and whether worker TLS is already cleared.
        struct TlsGuard {
            dropped: Arc<AtomicBool>,
            done: mpsc::Sender<(ThreadId, bool)>,
        }

        impl Drop for TlsGuard {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
                let _ = self
                    .done
                    .send((thread::current().id(), Local::current().is_none()));
            }
        }

        thread_local! {
            static TLS: RefCell<Option<(usize, TlsGuard)>> = const { RefCell::new(None) };
        }

        let cfg = config()
            .with_max_blocking_threads(NZU32!(1))
            .with_blocking_keep_alive(NZDuration!(Duration::from_millis(10)));

        Runner::new(cfg).start(|context| async move {
            let dropped = Arc::new(AtomicBool::new(false));
            let guard_dropped = dropped.clone();
            let (drop_tx, drop_rx) = mpsc::channel();
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel::<()>();

            // Hold the only blocking thread while queuing the second task so
            // keep-alive cannot expire between them.
            let first = context
                .child("first")
                .shared(true)
                .spawn(move |_| async move {
                    TLS.with(|slot| {
                        let mut slot = slot.borrow_mut();
                        assert!(slot.is_none());
                        *slot = Some((
                            1,
                            TlsGuard {
                                dropped: guard_dropped,
                                done: drop_tx,
                            },
                        ));
                    });

                    entered.send(()).unwrap();
                    released.recv_timeout(TEST_TIMEOUT).unwrap();
                    thread::current().id()
                });

            entering.await.unwrap();
            let second = context
                .child("second")
                .shared(true)
                .spawn(move |_| async move {
                    assert!(!dropped.load(Ordering::SeqCst));
                    TLS.with(|slot| {
                        let mut slot = slot.borrow_mut();
                        let (count, _) =
                            slot.as_mut().expect("TLS value must persist across tasks");
                        *count += 1;
                        (thread::current().id(), *count)
                    })
                });

            release.send(()).unwrap();
            let first_id = first.await.unwrap();
            let (second_id, count) = second.await.unwrap();
            assert_eq!(second_id, first_id);
            assert_eq!(count, 2);

            // Once the surplus thread reaches its keep-alive and exits, the native
            // TLS destructor runs with no worker installed.
            until_blocking(&context, |state| state.threads == 0).await;
            let (exited_id, worker_cleared) = drop_rx.recv_timeout(TEST_TIMEOUT).unwrap();
            assert_eq!(exited_id, first_id);
            assert!(worker_cleared);
        });
    }

    #[test]
    fn test_keep_alive_past_the_clock_never_expires() {
        // The keep-alive cannot be added to the clock, and the only thread above
        // the minimum waits idle without a deadline.
        let cfg = config()
            .with_max_blocking_threads(NZU32!(1))
            .with_blocking_keep_alive(NZDuration!(Duration::MAX));
        Runner::new(cfg).start(|context| async move {
            let mut threads = HashSet::new();
            for _ in 0..2 {
                let thread = context
                    .child("blocking")
                    .shared(true)
                    .spawn(|_| async { thread::current().id() })
                    .await
                    .unwrap();

                threads.insert(thread);
                until_blocking_idle(&context).await;
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.threads), (1, 1));
            }

            // The idle thread ran the second task.
            assert_eq!(threads.len(), 1);
        });
    }

    /// An idle blocking thread beyond the minimum keeps its original keep-alive
    /// deadline when woken early without a task.
    #[test]
    fn test_woken_idle_blocking_thread_keeps_its_first_deadline() {
        let keep_alive = Duration::from_millis(60);
        let cfg = config().with_blocking_keep_alive(NZDuration!(keep_alive));
        Runner::new(cfg).start(|context| async move {
            let last_busy = context
                .child("blocking")
                .shared(true)
                .spawn(|_| async { Instant::now() })
                .await
                .unwrap();

            until_blocking_idle(&context).await;

            // Wake the idle thread repeatedly without queuing a task, as a
            // spurious wake or a wake whose task another thread took does.
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(2) {
                let unparker = {
                    let state = context.shared.blocking.state();
                    if state.threads == 0 {
                        break;
                    }

                    state.idle.first().cloned()
                };

                if let Some(unparker) = unparker {
                    unparker.unpark();
                }

                context.sleep(Duration::from_millis(5)).await;
            }

            let state = context.shared.blocking.state();
            assert_eq!(state.threads, 0, "the thread outlived its keep-alive");
            assert!(last_busy.elapsed() >= keep_alive);
        });
    }

    #[test]
    fn test_runner_stops_idle_blocking_threads_at_shutdown() {
        // An idle thread that closure did not wake would hold up shutdown until its
        // keep-alive passed.
        let cfg = config().with_blocking_keep_alive(NZDuration!(Duration::from_secs(60)));
        let start = Instant::now();
        let (pool, shared) = Runner::new(cfg).start(|context| async move {
            let handles: Vec<_> = (0..4)
                .map(|_| context.child("blocking").shared(true).spawn(|_| async {}))
                .collect();

            for handle in handles {
                handle.await.unwrap();
            }

            until_blocking_idle(&context).await;
            assert!(context.shared.blocking.state().threads > 0);
            (
                context.shared.blocking.clone(),
                Arc::downgrade(&context.shared),
            )
        });

        // Every blocking thread released its services before the runner returned.
        assert!(start.elapsed() < Duration::from_secs(30));
        let state = pool.state();
        assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
        assert!(state.idle.is_empty() && state.queue.is_empty());
        assert!(shared.upgrade().is_none());
    }

    #[test]
    fn test_runner_waits_for_blocking_threads_to_exit() {
        let (paused, pausing) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (metadata, received) = mpsc::channel();
        let runner = thread::spawn(move || {
            Runner::new(config()).start(|context| async move {
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(|_| async {})
                    .await
                    .unwrap();

                until_blocking_idle(&context).await;

                // Hold the idle thread once closure wakes it to exit.
                let fault = inject_worker_fault(
                    FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
                    WorkerFault::BeforeBlockingExit(Box::new(move || {
                        paused.send(()).unwrap();
                        let _ = released.recv_timeout(TEST_TIMEOUT);
                    })),
                );

                metadata.send(context.shared.blocking.clone()).unwrap();
                fault
            })
        });

        // The held thread has not exited, so the runner cannot return, although
        // every task has finished.
        let pool = received.recv_timeout(TEST_TIMEOUT).unwrap();
        pausing.recv_timeout(TEST_TIMEOUT).unwrap();
        thread::sleep(Duration::from_millis(50));
        assert!(!runner.is_finished());
        {
            let state = pool.state();
            assert_eq!((state.reservations, state.slots, state.threads), (0, 0, 1));
        }

        release.send(()).unwrap();
        drop(runner.join().unwrap());
        assert_eq!(pool.state().threads, 0);
    }

    #[test]
    fn test_failed_blocking_worker_hands_queued_tasks_to_a_new_worker() {
        /// A waker whose destruction, once released, fails the worker that runs it
        /// with a payload whose own destruction panics.
        struct FailingDrop {
            /// Report the failing thread once destruction begins.
            entered: Mutex<Option<oneshot::Sender<ThreadId>>>,
            /// Keep destruction going until the test releases it.
            release: Mutex<mpsc::Receiver<()>>,
            /// Destructions of the failure's payloads.
            drops: Arc<AtomicUsize>,
        }

        // The destructor performs the callback, which Waker::noop cannot model.
        #[allow(clippy::manual_noop_waker)]
        impl Wake for FailingDrop {
            fn wake(self: Arc<Self>) {}
        }

        impl Drop for FailingDrop {
            fn drop(&mut self) {
                let entered = self.entered.get_mut().take().unwrap();
                entered.send(thread::current().id()).unwrap();
                let _ = self.release.get_mut().recv_timeout(TEST_TIMEOUT);
                panic_any(PanicPayload {
                    drops: self.drops.clone(),
                    panics: true,
                });
            }
        }

        let cfg = config()
            .with_max_blocking_threads(NZU32!(1))
            .with_catch_panics(true);

        Runner::new(cfg).start(|context| async move {
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel();
            let drops = Arc::new(AtomicUsize::new(0));
            let waker = Waker::from(Arc::new(FailingDrop {
                entered: Mutex::new(Some(entered)),
                release: Mutex::new(released),
                drops: drops.clone(),
            }));

            // The worker runs the deferred drop while it retires the task, with the
            // only slot held.
            let failed = context
                .child("failed")
                .shared(true)
                .spawn(move |_| async move {
                    Local::current().unwrap().borrow_mut().defer_drop(waker);
                });

            let thread = entering.await.unwrap();
            let queued = context
                .child("queued")
                .shared(true)
                .spawn(|_| async { thread::current().id() });

            assert_eq!(context.shared.blocking.state().queue.len(), 1);
            release.send(()).unwrap();
            failed.await.unwrap();

            // Reporting the failure destroys its payload, which panics again. The
            // thread survives both and runs the queued task on a new worker.
            select! {
                ran = queued => assert_eq!(ran.unwrap(), thread),
                _ = context.sleep(TEST_TIMEOUT) => panic!("the queued blocking task was stranded"),
            }

            assert_eq!(drops.load(Ordering::SeqCst), 2);
        });
    }

    /// A blocking worker callback failure with task panics uncaught still fails the
    /// runner even after the blocking task's own handle succeeded.
    #[test]
    fn test_uncaught_blocking_worker_callback_failure_fails_the_runner() {
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_catch_panics(false)).start(|context| async move {
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(|_| async {
                        Local::current()
                            .unwrap()
                            .borrow_mut()
                            .defer_drop(waker(Arc::new(PanicOnDrop)));
                    })
                    .await
                    .unwrap();

                // Wait for the blocking worker to report its failure before the
                // root returns.
                until_blocking(&context, |state| state.reservations == 0).await;
                42
            })
        }));

        let panic = result.expect_err("an uncaught blocking worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("injected worker failure"));
    }

    /// A blocking thread keeps running tasks that sleep and perform I/O after a
    /// caught task panic, which its blocking worker survives, and after a
    /// worker callback failure, which replaces its blocking worker.
    #[test]
    fn test_failed_blocking_worker_is_replaced_on_its_thread() {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            // Each task's sleeps use its blocking worker's timers, and its I/O
            // goes through its proxy to the blocking I/O worker.
            let blocking = |label: &'static str| {
                context
                    .child(label)
                    .shared(true)
                    .spawn(|context| async move {
                        context.sleep(Duration::from_millis(1)).await;
                        let (socket, mut peer) = UnixStream::pair().unwrap();
                        socket.set_nonblocking(true).unwrap();
                        peer.write_all(b"x").unwrap();
                        register_recv(Arc::new(socket.into())).await.unwrap();
                        thread::current().id()
                    })
            };

            let first = blocking("first").await.unwrap();
            until_blocking_idle(&context).await;

            // A task panic ends the task, and the thread runs the next one.
            let panicked = context
                .child("panicked")
                .shared(true)
                .spawn(|_| async { panic!("blocking task panicked") });

            assert!(matches!(panicked.await, Err(Error::Exited)));
            until_blocking_idle(&context).await;
            assert_eq!(blocking("after_panic").await.unwrap(), first);
            until_blocking_idle(&context).await;

            // A failed callback fails the blocking worker, and the thread runs
            // the next task on a new one.
            let failed = context.child("failed").shared(true).spawn(|_| async {
                Local::current()
                    .unwrap()
                    .borrow_mut()
                    .defer_drop(waker(Arc::new(PanicOnDrop)));
            });

            failed.await.unwrap();
            until_blocking_idle(&context).await;
            assert_eq!(blocking("after_failure").await.unwrap(), first);
            let state = context.shared.blocking.state();
            assert_eq!((state.slots, state.threads), (1, 1));
        });
    }

    #[test]
    fn test_blocking_threads_reuse_the_lowest_free_number() {
        let cfg = config()
            .with_min_blocking_threads(1)
            .with_blocking_keep_alive(NZDuration!(Duration::from_millis(10)));

        Runner::new(cfg).start(|context| async move {
            // Tasks that run at once, each on a thread of its own, report their
            // threads' names.
            let spawner = &context;
            let names = |tasks| async move {
                let barrier = Arc::new(Barrier::new(tasks));
                let handles: Vec<_> = (0..tasks)
                    .map(|_| {
                        let barrier = barrier.clone();
                        spawner
                            .child("blocking")
                            .shared(true)
                            .spawn(move |_| async move {
                                barrier.wait();
                                thread_name().unwrap()
                            })
                    })
                    .collect();

                let mut names = HashSet::new();
                for handle in handles {
                    names.insert(handle.await.unwrap());
                }
                names
            };

            let name = |number: usize| format!("iou-block-{number}");

            // The minimum took the first number, and two more threads the next.
            assert_eq!(names(3).await, (0..3).map(name).collect());

            // Two threads exit after their keep-alive, and the one left waits idle.
            until_blocking(&context, |state| {
                state.reservations == 0 && state.threads == 1 && state.idle.len() == 1
            })
            .await;

            let left = {
                let state = context.shared.blocking.state();
                state.numbers.iter().position(|taken| taken).unwrap()
            };

            // Two tasks take the idle thread and start one, which takes the lowest
            // free number.
            let lowest = if left == 0 { 1 } else { 0 };
            assert_eq!(names(2).await, HashSet::from([name(left), name(lowest)]));
        });
    }

    #[test]
    fn test_minimum_blocking_threads_start_with_the_runner_and_stay_idle() {
        let cfg = config()
            .with_min_blocking_threads(2)
            .with_blocking_keep_alive(NZDuration!(Duration::from_millis(10)));

        let (pool, shared) = Runner::new(cfg).start(|context| async move {
            // The runner started the minimum before its root, and it waits idle
            // before any blocking task is spawned.
            assert_eq!(context.shared.blocking.state().slots, 2);
            until_blocking(&context, |state| state.idle.len() == 2).await;

            // Four tasks that run at once take the two idle threads and start two
            // more.
            let barrier = Arc::new(Barrier::new(4));
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let barrier = barrier.clone();
                    context
                        .child("blocking")
                        .shared(true)
                        .spawn(move |_| async move {
                            barrier.wait();
                            thread::current().id()
                        })
                })
                .collect();

            let mut threads = HashSet::new();
            for handle in handles {
                threads.insert(handle.await.unwrap());
            }

            assert_eq!(threads.len(), 4);

            // Two threads exit after their keep-alive, and the other two stay idle
            // for many more.
            until_blocking(&context, |state| {
                state.reservations == 0 && state.threads == 2
            })
            .await;
            context.sleep(Duration::from_millis(100)).await;
            {
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.threads, state.idle.len()), (2, 2, 2));
            }

            (
                context.shared.blocking.clone(),
                Arc::downgrade(&context.shared),
            )
        });

        // Shutdown stopped the idle minimum, which released the runner's services.
        let state = pool.state();
        assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
        assert!(state.idle.is_empty());
        assert!(shared.upgrade().is_none());
    }

    /// The configured minimum blocking threads are already created and listed idle
    /// before the root factory runs, so a synchronous spawn in the factory takes
    /// one immediately.
    #[test]
    fn test_minimum_blocking_threads_take_tasks_spawned_by_the_root_factory() {
        let cfg = config().with_min_blocking_threads(1);
        Runner::new(cfg).start(|context| {
            {
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.threads, state.idle.len()), (1, 1, 1));
            }

            // The minimum is listed idle before the root factory runs, so a task it
            // spawns at once goes to the minimum's thread, even before that thread
            // gets to wait.
            let handle = context
                .child("blocking")
                .shared(true)
                .spawn(|_| async { thread_name().unwrap() });

            async move {
                assert_eq!(handle.await.unwrap(), "iou-block-0");
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.threads), (1, 1));
            }
        });
    }

    #[test]
    fn test_minimum_blocking_thread_creation_failure_fails_the_runner() {
        /// Record the thread's unwind state when the unbuilt root is destroyed,
        /// and fail that destruction unless it unwinds.
        struct FailingObserver(Arc<Mutex<Option<bool>>>);

        impl Drop for FailingObserver {
            fn drop(&mut self) {
                let panicking = thread::panicking();
                *self.0.lock() = Some(panicking);
                if !panicking {
                    panic!("root builder destructor failed");
                }
            }
        }

        let called = Cell::new(false);
        let state = Arc::new(Mutex::new(None));
        let observer = FailingObserver(state.clone());

        // The second of three minimum blocking threads fails to be created.
        BLOCKING_FAIL_AFTER.set(Some(1));
        let result = catch_unwind(AssertUnwindSafe(|| {
            let called = &called;
            Runner::new(config().with_min_blocking_threads(3)).start(move |_| {
                drop(observer);
                called.set(true);
                async {}
            });
        }));

        // The failure fails the runner without building its root, which was
        // destroyed outside any unwind.
        let panic =
            result.expect_err("minimum blocking thread creation failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("injected worker launch failure"));
        assert!(!called.get());
        assert_eq!(*state.lock(), Some(false));

        // Shutdown stopped the thread that started and freed every number.
        let pool = BLOCKING_KEPT.take().expect("a blocking pool must be kept");
        let state = pool.state();
        assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
        assert!(state.idle.is_empty());
        assert!(state.numbers.iter().all(|taken| !taken));
    }

    /// A blocking spawn whose thread cannot be created panics in its caller even
    /// while another blocking thread runs, rather than queue its task behind a
    /// task that may never end.
    #[test]
    fn test_blocking_thread_creation_failure_panics_beside_a_running_thread() {
        Runner::new(config()).start(|context| async move {
            // One blocking thread runs a task.
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel::<()>();
            let running = context
                .child("running")
                .shared(true)
                .spawn(move |_| async move {
                    entered.send(()).unwrap();
                    released.recv_timeout(TEST_TIMEOUT).unwrap();
                });

            entering.await.unwrap();

            let _fault = inject_worker_fault(
                FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
                WorkerFault::Launch,
            );
            let result = catch_unwind(AssertUnwindSafe(|| {
                drop(context.child("failed").shared(true).spawn(|_| async {}));
            }));

            let panic = result.expect_err("thread creation failure must panic in its caller");
            assert!(extract_panic_message(&*panic).contains("failed to spawn thread"));

            // The failed spawn left nothing queued, and the running thread keeps
            // its slot.
            {
                let state = context.shared.blocking.state();
                assert_eq!((state.reservations, state.queue.len()), (1, 0));
                assert_eq!((state.slots, state.threads), (1, 1));
            }

            release.send(()).unwrap();
            running.await.unwrap();
        });
    }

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
