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
//! thread that can take a task. Surplus threads reach their keep-alive and
//! exit, down to the configured minimum. The runner starts that minimum
//! before its root, and the threads that remain at the minimum wait without
//! a deadline. A new thread takes the lowest number that no thread holding a
//! slot uses for its name.
//!
//! A blocking thread runs each task as the root of its blocking worker, a solo
//! worker without a ring. The worker closes the task's I/O and sleeps when the
//! task ends, and takes a new mailbox and new timers before the thread waits
//! for the next task. A worker that fails is replaced by a new one.
//!
//! # Storage
//!
//! A storage job is a synchronous closure. It runs on the same threads as
//! blocking tasks, without a task root or an I/O proxy. Once admitted, the
//! job finishes even if its caller is cancelled.
//!
//! A blocking task keeps its thread while waiting. With one task slot, a
//! task waiting for a child to open a file would deadlock if the open also
//! needed a task slot. When all slots are taken, the pool can start one
//! extra ringless thread. It skips queued tasks and runs storage in order.
//! With a free task slot, threads take the oldest work of either kind.
//!
//! A final descriptor close can arrive after task and job admission ends,
//! even as the last I/O worker retires requests. Shutdown drains those
//! closes without starting new threads.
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

use super::{Config, Launch, Resident, Shared, Task, TaskRoot, Worker};
use crate::{
    Error,
    iouring::{
        engine::{
            mailbox::{Mailbox, Message},
            park::{Parker, Unparker},
            proxy::Scope,
        },
        panics::Panics,
        sched::local::Local,
    },
    utils::Panicker,
};
use commonware_utils::{
    bitmap::BitMap,
    channel::oneshot,
    sync::{Condvar, Mutex, MutexGuard},
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    mem,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::Pin,
    rc::Rc,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    thread::{self, JoinHandle},
    time::Instant,
};

/// The rejection path delivers the launch error through the same channel.
type Job = Box<dyn FnOnce(Result<(), Error>) + Send>;

/// One unit of work on a ringless thread.
pub(super) enum Work {
    /// A user task with a reservation.
    Task(Launch<Reservation>),
    /// A ready filesystem sequence with a result channel.
    Job(Job),
    /// Cleanup has no observer to receive a thread creation error.
    Close(Job),
}

thread_local! {
    // Separate from Local so retiring a descriptor never borrows the driver.
    static POOL: RefCell<Weak<Shared>> = const { RefCell::new(Weak::new()) };
}

/// Installed on every worker with a ring through driver cleanup.
pub(super) struct StorageScope;

impl StorageScope {
    pub(super) fn install(shared: &Arc<Shared>) -> Self {
        POOL.with(|pool| pool.replace(Arc::downgrade(shared)));
        Self
    }
}

impl Drop for StorageScope {
    fn drop(&mut self) {
        POOL.with(|pool| pool.take());
    }
}

/// The current ring worker's pool. Blocking tasks and foreign threads can
/// perform synchronous work themselves.
pub(crate) fn storage_pool() -> Option<Arc<Shared>> {
    POOL.try_with(|pool| pool.borrow().upgrade()).ok().flatten()
}

impl Shared {
    /// Run an independent wait for directory turns as an ordinary pool task.
    /// Task cleanup at shutdown drops the waiter and closes its result channel.
    pub(crate) fn wait_for_turn(&self, wait: impl Future<Output = ()> + Send + 'static) {
        if let Err(task) = Task::register(wait, &self.tasks, Arc::downgrade(&self.pool)) {
            task.clear();
        }
    }

    /// Submit one ready storage job. Deliver a failure outside the queue lock.
    pub(crate) fn submit_job(
        self: &Arc<Self>,
        job: impl FnOnce(Result<(), Error>) + Send + 'static,
    ) {
        if let Err((Work::Job(job), error)) = self.blocking.submit(self, Work::Job(Box::new(job))) {
            job(Err(error));
        }
    }

    /// Queue descriptor cleanup even after task registration closes.
    /// A first thread that cannot start leaves the job in the FIFO for
    /// the next thread or, failing that, the runner after it stops polling.
    pub(crate) fn retire(self: &Arc<Self>, job: impl FnOnce() + Send + 'static) {
        self.blocking
            .submit(self, Work::Close(Box::new(move |_| job())))
            .unwrap_or_else(|_| unreachable!("cleanup cannot be rejected"));
    }
}

/// Run a filesystem sequence to completion even if its observer disappears.
pub(crate) async fn offload<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let Some(pool) = storage_pool() else {
        return job();
    };
    let (send, receive) = oneshot::channel();
    pool.submit_job(move |admitted| {
        let _ = send.send(catch_unwind(AssertUnwindSafe(|| {
            admitted.and_then(|()| job())
        })));
    });
    match receive.await.expect("blocking job lost its sender") {
        Ok(value) => value,
        Err(panic) => resume_unwind(panic),
    }
}

/// Registration, dispatch, and cleanup barrier for blocking tasks and the
/// threads that run them.
///
/// A blocking task waits in the queue until a blocking thread takes it.
/// Below the task limit, a spawn wakes the most recently idle blocking thread
/// or starts a new one if a slot is available. Every blocking thread
/// checks the queue under the lock before it waits idle or gives up its slot,
/// so each queued task has a thread that will take it. If starting the
/// first thread fails, only a close can wait without a thread. Shutdown
/// runs it after every pool worker has destroyed its driver.
#[derive(Default)]
pub(super) struct Pool {
    /// Registration gate, counts, idle blocking threads, and queued blocking
    /// tasks, protected by one lock.
    state: Mutex<State>,
    /// Notify shutdown of new closes and the end of task and thread cleanup.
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
    /// one, or is starting, including any extra thread for storage.
    pub(super) slots: usize,
    /// Threads currently running user tasks, capped independently of storage.
    running: usize,
    /// Blocking threads that have not finished their final cleanup, including
    /// those that have given up their slot.
    pub(super) threads: usize,
    /// Unparkers of the blocking threads waiting idle, the most recently idle
    /// last.
    pub(super) idle: Vec<Unparker>,
    /// Blocking tasks and storage jobs waiting for a thread, oldest first.
    pub(super) queue: Queue,
    /// Which numbers the blocking threads holding a slot use in their names, so
    /// a new thread takes the lowest free one.
    pub(super) numbers: BitMap,
}

/// Each consumer takes the oldest work it can run. A spare worker at
/// the task limit can only take storage, and the runner can only take
/// closes during shutdown. Keep a FIFO per kind so neither has to
/// search past or move other work while holding the pool lock.
#[derive(Default)]
pub(super) struct Queue {
    /// Submission order shared by all three queues. An empty front
    /// compares as u64::MAX, which is never assigned.
    next: u64,
    tasks: VecDeque<(u64, Launch<Reservation>)>,
    jobs: VecDeque<(u64, Job)>,
    closes: VecDeque<(u64, Job)>,
}

impl Queue {
    fn is_empty(&self) -> bool {
        self.tasks.is_empty() && self.jobs.is_empty() && self.closes.is_empty()
    }

    /// Assign an order while the pool lock serializes submissions.
    fn push(&mut self, work: Work) {
        let order = self.next;
        self.next = order
            .checked_add(1)
            .expect("blocking queue order exhausted");
        match work {
            Work::Task(task) => self.tasks.push_back((order, task)),
            Work::Job(job) => self.jobs.push_back((order, job)),
            Work::Close(close) => self.closes.push_back((order, close)),
        }
    }

    /// At the task limit, skip launches without changing their order.
    fn pop(&mut self, allow_task: bool) -> Option<Work> {
        let job = self.jobs.front().map_or(u64::MAX, |entry| entry.0);
        let close = self.closes.front().map_or(u64::MAX, |entry| entry.0);
        if allow_task
            && self
                .tasks
                .front()
                .is_some_and(|entry| entry.0 < job.min(close))
        {
            self.tasks.pop_front().map(|(_, task)| Work::Task(task))
        } else if job < close {
            self.jobs.pop_front().map(|(_, job)| Work::Job(job))
        } else {
            self.take_close().map(Work::Close)
        }
    }

    /// Shutdown can run a close even if older tasks and jobs are waiting.
    fn take_close(&mut self) -> Option<Job> {
        self.closes.pop_front().map(|(_, close)| close)
    }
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

    /// Take a close for the runner to execute outside both gate locks.
    pub(super) fn take_close(&self) -> Option<Job> {
        self.state.lock().queue.take_close()
    }

    /// Wait until every reserved blocking task has finished its cleanup and
    /// every blocking thread has exited. Call after [`Self::close`] so no new
    /// reservation can extend the count. Wait again after joining the blocking
    /// I/O worker, which can retire more files.
    pub(super) fn wait(&self) {
        let mut state = self.state.lock();
        loop {
            // A factory with a reservation can itself be waiting for the
            // directory hold owned by a close. Drain while waiting, including
            // closes whose first thread failed to start.
            if let Some(close) = state.queue.take_close() {
                MutexGuard::unlocked(&mut state, || Panics::contain(|| close(Ok(()))));
            } else if state.is_done() {
                debug_assert!(state.queue.is_empty());
                return;
            } else {
                #[cfg(test)]
                super::tests::before_reservation_wait();

                self.done.wait(&mut state);
            }
        }
    }

    /// Queue a task or storage job and wake the most recently idle thread
    /// that can run it. At the task limit only storage can wake an idle
    /// thread or start one additional thread.
    /// A task joins the queue once its factory has returned. Closing the pool
    /// refuses tasks and jobs, leaving the caller to drop them after unlocking.
    /// The runner still drains closes.
    ///
    /// A new thread is created under the lock and before the task is queued, so
    /// it can take the task only once the lock is released, and a failure
    /// leaves a launch or an observed job with the caller. Even if other
    /// threads hold slots, their tasks may never end or may wait for this
    /// one. A close always joins the queue, even if only shutdown can run it.
    pub(super) fn submit(&self, shared: &Arc<Shared>, launch: Work) -> Result<(), (Work, Error)> {
        let mut state = self.state.lock();
        if state.closed {
            if !matches!(launch, Work::Close(_)) {
                return Err((launch, Error::Closed));
            }

            // Shutdown can be waiting on either gate. Release the pool
            // lock before taking the dedicated gate's lock.
            state.queue.push(launch);
            self.done.notify_one();
            drop(state);
            shared.dedicated.notify_close();
            return Ok(());
        }

        // At the task limit an idle thread can only run storage. The
        // next thread to finish a task checks the queue before parking.
        let max = shared.cfg.max_blocking_threads.get() as usize;
        if state.running == max && matches!(launch, Work::Task(_)) {
            state.queue.push(launch);
            return Ok(());
        }

        if let Some(unparker) = state.idle.pop() {
            state.queue.push(launch);
            drop(state);
            unparker.unpark();
            return Ok(());
        }

        // Count queued launches too. A thread woken for one of them
        // can take a task that waits synchronously for this job.
        let tasks = state.running + state.queue.tasks.len();
        let saturated = state.slots == max && tasks >= max && !matches!(launch, Work::Task(_));

        // An existing storage worker checks the FIFO before it parks or
        // exits. Later launches cannot pass the close, so a drop burst can
        // share that worker without growing a thread per file.
        let covered = matches!(launch, Work::Close(_)) && state.slots > tasks;
        if !covered
            && (state.slots < max || saturated)
            && let Err(error) = Self::start_thread(&mut state, shared, Parker::new(), false)
            && !matches!(launch, Work::Close(_))
        {
            return Err((launch, Error::Io(error.into())));
        }

        state.queue.push(launch);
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

    /// Release any finished task slot and take the oldest eligible work for
    /// thread `number`, already listed idle if `listed_idle`. With no work, the
    /// thread lists itself idle and waits on `parker` until a spawn or closure
    /// notifies it. While more threads than `cfg`'s minimum hold slots, it
    /// waits for at most `cfg`'s keep-alive in all.
    ///
    /// Returns `None`, after giving up the thread's slot and its number, once
    /// the pool has closed or the keep-alive has passed. The thread must
    /// then exit.
    fn next(
        &self,
        parker: &Parker,
        number: u64,
        listed_idle: bool,
        finished_task: bool,
        cfg: &Config,
    ) -> Option<Work> {
        let mut state = self.state.lock();
        if finished_task {
            state.running -= 1;
        }
        let mut expiry = None;

        // A thread is listed idle only while it waits below, or, when
        // start_minimum listed it, before its first call, so it withdraws a
        // listing that no spawn or closure took.
        if listed_idle {
            state.withdraw(parker);
        }

        loop {
            let allow_task = state.running < cfg.max_blocking_threads.get() as usize;
            if let Some(work) = state.queue.pop(allow_task) {
                if matches!(work, Work::Task(_)) {
                    state.running += 1;
                }
                return Some(work);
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
    let mut finished_task = false;
    while let Some(launch) = shared.blocking.next(
        &worker.parker,
        number,
        mem::take(&mut listed_idle),
        mem::take(&mut finished_task),
        &shared.cfg,
    ) {
        let launch = match launch {
            Work::Task(task) => task,
            Work::Job(job) | Work::Close(job) => {
                Panics::contain(|| job(Ok(())));
                continue;
            }
        };

        finished_task = true;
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
    /// thread. Call once no blocking thread remains to hand it another request.
    pub(super) fn stop(mut self) {
        self.halt();
    }

    /// Signal the worker and join it once. The signal runs no user code, so no
    /// unwind can detach the thread between its take and its join. The worker
    /// catches its failures inside [`Resident::run`] and publishes them through
    /// the runner's worker-failure channel, so the join succeeds.
    fn halt(&mut self) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        self.stop.store(true, Ordering::Release);
        let _ = self.mailbox.send(Message::WakeRoot);

        #[cfg(test)]
        tests::before_io_join();

        thread
            .join()
            .expect("blocking I/O worker catches all failures");
    }
}

impl Drop for IoWorker {
    fn drop(&mut self) {
        // Stop the worker when an unwind bypasses explicit shutdown.
        self.halt();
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
        task::{ArcWake, waker},
    };
    use std::{
        cell::{Cell, RefCell},
        collections::HashSet,
        fs,
        io::{self, Read as _, Write as _},
        os::{fd::OwnedFd, unix::net::UnixStream},
        panic::{AssertUnwindSafe, catch_unwind, panic_any},
        path::Path,
        ptr,
        sync::{
            Barrier, Weak,
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc,
        },
        thread::{self, ThreadId},
        time::Duration,
    };

    impl Shared {
        /// Hold a thread in a storage job without using a user task slot.
        /// The returned sender releases it after the test inspects the queue.
        pub(crate) async fn pause_storage(self: &Arc<Self>) -> mpsc::Sender<()> {
            let (entered, entering) = oneshot::channel();
            let (release, wait) = mpsc::channel();
            self.submit_job(move |admitted| {
                admitted.unwrap();
                entered.send(()).unwrap();
                wait.recv_timeout(TEST_TIMEOUT).unwrap();
            });

            entering.await.unwrap();
            release
        }
    }

    impl blocking::Queue {
        /// Count all work still waiting for a thread.
        pub fn len(&self) -> usize {
            self.tasks.len() + self.jobs.len() + self.closes.len()
        }
    }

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

        /// Keep the blocking pool after a failed minimum thread launch.
        static BLOCKING_KEPT: RefCell<Option<Arc<blocking::Pool>>> = const { RefCell::new(None) };

        /// One-shot signal for the blocking I/O worker join on this thread.
        static IO_JOIN_WAITING: RefCell<Option<mpsc::Sender<()>>> = const { RefCell::new(None) };
    }

    /// Signal right before joining the blocking I/O worker thread.
    pub(super) fn before_io_join() {
        if let Some(waiting) = IO_JOIN_WAITING.with(RefCell::take) {
            let _ = waiting.send(());
        }
    }

    /// Run a closure on a fresh thread armed to signal right before joining the
    /// blocking I/O worker.
    fn spawn_io_join_waiter<T: Send + 'static>(
        run: impl FnOnce() -> T + Send + 'static,
    ) -> (thread::JoinHandle<T>, mpsc::Receiver<()>) {
        let (waiting, observed) = mpsc::channel();
        let waiter = thread::spawn(move || {
            IO_JOIN_WAITING.with(|slot| *slot.borrow_mut() = Some(waiting));
            run()
        });

        (waiter, observed)
    }

    /// Inject a launch failure while the caller holds the blocking pool lock.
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

    /// Poll without yielding to task cancellation, bounded by `TEST_TIMEOUT`.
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

    fn spawn<T, F>(context: &Context, f: impl FnOnce(Context) -> F + Send + 'static) -> Handle<T>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        context.child("blocking").shared(true).spawn(f)
    }

    /// Occupy a blocking thread until the runner aborts the task.
    async fn occupy(context: &Context) {
        let (started, starting) = oneshot::channel();
        spawn(context, move |_| async move {
            started.send(()).unwrap();
            pending::<()>().await;
        });
        starting.await.unwrap();
    }

    /// Occupy one slot until the test releases the blocking thread.
    async fn hold_thread(context: &Context) -> (mpsc::Sender<()>, Handle<ThreadId>) {
        let (entered, entering) = oneshot::channel();
        let (release, released) = mpsc::channel();
        let task = spawn(context, move |_| async move {
            entered.send(()).unwrap();
            released.recv_timeout(TEST_TIMEOUT).unwrap();
            thread::current().id()
        });

        entering.await.unwrap();
        (release, task)
    }

    /// Start all tasks before letting any blocking thread become idle.
    async fn wave(context: &Context, count: usize) -> HashSet<String> {
        let barrier = Arc::new(Barrier::new(count));
        let tasks: Vec<_> = (0..count)
            .map(|_| {
                let barrier = barrier.clone();
                spawn(context, move |_| async move {
                    barrier.wait();
                    (thread::current().id(), thread_name().unwrap())
                })
            })
            .collect();

        let mut threads = HashSet::new();
        let mut names = HashSet::new();
        for task in tasks {
            let (id, name) = task.await.unwrap();
            assert!(threads.insert(id));
            assert!(names.insert(name));
        }
        names
    }

    fn services(context: &Context) -> (Arc<Pool>, Weak<Shared>) {
        (
            context.shared.blocking.clone(),
            Arc::downgrade(&context.shared),
        )
    }

    fn assert_stopped((pool, shared): (Arc<Pool>, Weak<Shared>)) {
        let state = pool.state();
        assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
        assert!(state.idle.is_empty() && state.queue.is_empty());
        assert!(shared.upgrade().is_none());
    }

    fn assert_blob(directory: &Path, name: &[u8], expected: &[u8]) {
        let path = directory
            .join("partition")
            .join(commonware_formatting::hex(name));
        assert!(fs::read(path).unwrap().ends_with(expected));
    }

    fn socket() -> (Arc<OwnedFd>, UnixStream) {
        let (socket, peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        (Arc::new(socket.into()), peer)
    }

    async fn until_retired(context: &Context, fd: &Arc<OwnedFd>) {
        until_blocking(context, |_| {
            Arc::strong_count(fd) == 1 && context.shared.pending_operations.get() == 0
        })
        .await;
    }

    fn observe<F: Future + Unpin>(future: &mut F, waker: &Waker) {
        assert!(
            future
                .poll_unpin(&mut TaskContext::from_waker(waker))
                .is_pending()
        );
    }

    fn pending_recv(waker: Waker) -> (Operation, UnixStream) {
        let (fd, peer) = socket();
        let mut recv = register_recv(fd);
        observe(&mut recv, &waker);
        (recv, peer)
    }

    /// Signal once, optionally hold the waking worker, then optionally fail it.
    struct HoldingWaker {
        woken: Mutex<Option<mpsc::Sender<()>>>,
        release: Option<Mutex<mpsc::Receiver<()>>>,
        fail: bool,
    }

    impl ArcWake for HoldingWaker {
        fn wake_by_ref(this: &Arc<Self>) {
            let Some(woken) = this.woken.lock().take() else {
                return;
            };

            let _ = woken.send(());
            if let Some(release) = &this.release {
                let _ = release.lock().recv_timeout(TEST_TIMEOUT);
            }

            assert!(!this.fail, "blocking I/O waker failed");
        }
    }

    fn signal(release: Option<mpsc::Receiver<()>>, fail: bool) -> (Waker, mpsc::Receiver<()>) {
        let (woken, waking) = mpsc::channel();
        let waker = waker(Arc::new(HoldingWaker {
            woken: Mutex::new(Some(woken)),
            release: release.map(Mutex::new),
            fail,
        }));
        (waker, waking)
    }

    /// Complete the receive only after the poll installs its waker.
    fn wake_io(waker: Waker) -> Operation {
        let (recv, mut peer) = pending_recv(waker);
        peer.write_all(b"x").unwrap();
        recv
    }

    /// Dropping the sender releases the blocking I/O worker from its wake.
    fn hold_io(fail: bool) -> (Operation, mpsc::Sender<()>) {
        let (release, released) = mpsc::channel();
        let (waker, waking) = signal(Some(released), fail);
        let recv = wake_io(waker);
        waking.recv_timeout(TEST_TIMEOUT).unwrap();
        (recv, release)
    }

    fn expect_io_failure<F: Future>(cfg: Config, root: impl FnOnce(Context) -> F) {
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(cfg.with_catch_panics(true)).start(root)
        }));
        let panic = result
            .err()
            .expect("blocking I/O worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
    }

    /// Install a failing observer on the blocking I/O worker itself. Only
    /// driver closure wakes it while the peer stays silent.
    struct Register(mpsc::Sender<(Operation, UnixStream)>);

    impl ArcWake for Register {
        fn wake_by_ref(this: &Arc<Self>) {
            assert!(this.0.send(pending_recv(signal(None, true).0)).is_ok());
        }
    }

    /// Record a callback after borrowing the closing worker or just before
    /// panicking. The request and its observer use independent counters.
    struct Probe {
        count: AtomicUsize,
        fail: bool,
    }

    impl Probe {
        fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                count: AtomicUsize::new(0),
                fail,
            })
        }

        fn record(&self) {
            if !self.fail {
                Local::with_current(|local| assert!(local.unwrap().is_closing()));
            }

            self.count.fetch_add(1, Ordering::SeqCst);
            assert!(!self.fail, "discarded proxy callback failed");
        }
    }

    impl ArcWake for Probe {
        fn wake_by_ref(this: &Arc<Self>) {
            this.record();
        }
    }

    struct DiscardedBytes(Arc<Probe>);

    impl AsRef<[u8]> for DiscardedBytes {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Drop for DiscardedBytes {
        fn drop(&mut self) {
            self.0.record();
        }
    }

    fn register_send(bytes: Bytes) -> Operation {
        let (fd, _peer) = socket();
        Operation::register(Request::Send(SendRequest {
            fd,
            write: IoBufs::from(IoBuf::from(bytes)).into(),
            deadline: None,
        }))
    }

    /// Run a callback during destruction, including when the last copy of a
    /// waker is dropped while the thread is unwinding.
    struct OnDrop<F: FnOnce()>(Mutex<Option<F>>);

    impl<F: FnOnce()> OnDrop<F> {
        fn new(callback: F) -> Self {
            Self(Mutex::new(Some(callback)))
        }
    }

    impl<F: FnOnce() + Send> ArcWake for OnDrop<F> {
        fn wake_by_ref(_: &Arc<Self>) {}
    }

    impl<F: FnOnce()> Drop for OnDrop<F> {
        fn drop(&mut self) {
            let callback = self.0.get_mut().take().unwrap();
            callback();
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

    fn failing_recv(observed: Arc<Mutex<Option<bool>>>) -> (Operation, UnixStream) {
        let observer = OnDrop::new(move || {
            *observed.lock() = Some(thread::panicking());
            panic!("observer waker destructor failed");
        });
        pending_recv(waker(Arc::new(observer)))
    }

    fn fail_callback() {
        Local::current()
            .unwrap()
            .borrow_mut()
            .defer_drop(waker(Arc::new(PanicOnDrop)));
    }

    #[rstest::rstest]
    #[case::reserve_first(true)]
    #[case::close_first(false)]
    fn test_blocking_reservation_before_close_remains_counted_until_release(
        #[case] reserve_first: bool,
    ) {
        let pool = Arc::new(Pool::default());
        let reservation = reserve_first.then(|| pool.reserve().unwrap());
        pool.close();
        assert_eq!(pool.state().reservations, usize::from(reserve_first));

        let (done, finished) = mpsc::channel();
        let (waiter, waiting) = spawn_waiter({
            let pool = pool.clone();
            move || {
                assert!(pool.reserve().is_none());
                pool.wait();
                assert_eq!(pool.state().reservations, 0);
                done.send(()).unwrap();
            }
        });

        if reserve_first {
            waiting
                .recv_timeout(TEST_TIMEOUT)
                .expect("the blocking pool must wait for the reservation");
        }

        drop(reservation);
        finished.recv_timeout(TEST_TIMEOUT).unwrap();
        waiter.join().unwrap();
        assert_eq!(pool.state().reservations, 0);
    }

    /// A launch refused before tree abort drops on its caller while reserved.
    #[rstest::rstest]
    #[case::free(false)]
    #[case::saturated(true)]
    fn test_blocking_launch_refused_between_close_and_abort(#[case] active_thread: bool) {
        for catch in [false, true] {
            for panic_on_drop in [false, true] {
                let cfg = config()
                    .with_catch_panics(catch)
                    .with_max_blocking_threads(NZU32!(1));
                Runner::new(cfg)
                    .start(|context| async move {
                        if active_thread {
                            occupy(&context).await;
                        }

                        let pool = context.shared.blocking.clone();
                        let active = usize::from(active_thread);
                        refuse_launch(
                            context.child("refused").shared(true),
                            context.child("sibling"),
                            panic_on_drop,
                            Some(FaultKey::Blocking(Arc::downgrade(&pool))),
                            move |reserved| {
                                let state = pool.state();
                                assert!(state.closed && state.queue.is_empty());
                                assert_eq!(state.reservations, active + reserved);
                                assert_eq!((state.slots, state.threads), (active, active));
                            },
                        )
                        .await
                    })
                    .check();
            }
        }
    }

    #[test]
    fn test_concurrent_blocking_tasks_perform_storage_io() {
        let cfg = config().with_worker_threads(NZUsize!(2));
        let directory = cfg.storage_directory().clone();
        let stopped = Runner::new(cfg).start(|context| async move {
            let started = Arc::new(AtomicUsize::new(0));
            let mut tasks = Vec::new();
            for index in 0..8u8 {
                let started = started.clone();
                tasks.push(spawn(&context, move |context| async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    spin_until(|| started.load(Ordering::SeqCst) == 8, "every task");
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
                }));
            }

            let mut threads = HashSet::new();
            for task in tasks {
                assert!(threads.insert(task.await.unwrap()));
            }
            services(&context)
        });

        assert_stopped(stopped);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_release_queued_behind_admission_retires_the_request() {
        Runner::new(config()).start(|context| async move {
            let (fd, _peer) = socket();
            let held = fd.clone();
            spawn(&context, move |context| async move {
                let recv = register_recv(fd);
                spin_until(
                    || context.shared.pending_operations.get() == 1,
                    "the admission",
                );
                drop(recv);
            })
            .await
            .unwrap();

            until_retired(&context, &held).await;
        });
    }

    #[test]
    fn test_receive_dropped_before_its_admission_reaches_no_socket() {
        Runner::new(config()).start(|context| async move {
            spawn(&context, |_| async {
                let (_held, release) = hold_io(false);

                // Stagger each drop so a turn ends between an admission and its
                // release, with a byte ready for every receive.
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

                // A later receive completes after all releases are applied.
                let (fd, mut peer) = socket();
                peer.write_all(b"x").unwrap();
                register_recv(fd).await.unwrap();
                for (mut socket, _peer) in sockets {
                    assert_eq!(socket.read(&mut [0; 1]).unwrap(), 1);
                }
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn test_ending_blocking_task_wakes_an_escaped_operations_observer() {
        Runner::new(config()).start(|context| async move {
            let (fd, _peer) = socket();
            let observed = fd.clone();
            let (escaped, escaping) = oneshot::channel();
            let (end, ending) = mpsc::channel();
            let task = spawn(&context, move |_| async move {
                assert!(escaped.send(register_recv(fd)).is_ok());
                ending.recv_timeout(TEST_TIMEOUT).unwrap();
            });

            // Observe the admitted receive before ending the task.
            let mut recv = escaping.await.unwrap();
            let (waker, waking) = signal(None, false);
            observe(&mut recv, &waker);
            until_blocking(&context, |_| context.shared.pending_operations.get() == 1).await;

            end.send(()).unwrap();
            task.await.unwrap();
            waking.recv_timeout(TEST_TIMEOUT).unwrap();
            assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
            until_retired(&context, &observed).await;
        });
    }

    /// A blocking task still running at shutdown keeps working storage I/O
    /// after worker zero closes its own I/O and while it waits for the blocking
    /// pool. A read the aborted task polls to completion returns its data, and
    /// a write it registers before yielding still reaches the file before the
    /// runner returns.
    ///
    /// The root returns a pending receive whose waker tells the task when
    /// worker zero closes its own I/O.
    #[test]
    fn test_blocking_task_io_works_while_the_pool_shuts_down() {
        let cfg = config();
        let directory = cfg.storage_directory().clone();
        let (observed, read_outcome) = mpsc::channel();
        let kept = Runner::new(cfg).start(|context| async move {
            let (entered, entering) = oneshot::channel();
            let (waker, closed) = signal(None, false);

            // Worker zero signals when it waits for the blocking pool.
            let waiting = arm_waiter();
            spawn(&context, move |context| async move {
                let (blob, _) = context.open("partition", b"busy").await.unwrap();
                blob.write_at(0, b"early", WriteOptions::default())
                    .await
                    .unwrap();

                // Wait on this thread until worker zero closes its own I/O, by
                // which time both pools are closed.
                entered.send(()).unwrap();
                closed.recv_timeout(TEST_TIMEOUT).unwrap();
                assert!(context.shared.blocking.state().closed && context.shared.pool.is_stopped());

                // Wait until worker zero blocks in `Pool::wait`, proving
                // shutdown has not stopped the blocking I/O worker early.
                waiting
                    .recv_timeout(TEST_TIMEOUT)
                    .expect("worker zero must wait for blocking tasks before stopping I/O");

                assert!(context.shared.blocking_io.is_open());

                // The task is aborted. Poll without yielding until the read
                // finishes, then register a retained write before yielding.
                let mut read = pin!(blob.read_at(0, 5, ReadOptions::default()));
                let bytes = poll_until_ready(&mut read, "the read").unwrap();
                observed.send(bytes).unwrap();
                let _ = blob.write_at(0, b"after", WriteOptions::SYNC).await;
            });

            // Keep the silent receive past shutdown so worker zero wakes its
            // observer only when closing its own I/O.
            entering.await.unwrap();
            pending_recv(waker)
        });

        // The read saw the first write, and the write registered during
        // shutdown finished before the runner returned.
        drop(kept);
        let bytes = read_outcome.recv_timeout(TEST_TIMEOUT).unwrap();
        assert_eq!(bytes.coalesce().as_ref(), b"early");
        assert_blob(&directory, b"busy", b"after");
        fs::remove_dir_all(directory).unwrap();
    }

    /// Shutdown drains completed, active and queued blocking work together.
    #[test]
    fn test_blocking_io_across_shutdown() {
        let cfg = config()
            .with_worker_threads(NZUsize!(2))
            .with_max_blocking_threads(NZU32!(2));
        let directory = cfg.storage_directory().clone();
        let drops = Arc::new(AtomicUsize::new(0));
        let queued_drops = drops.clone();
        let (fd, _peer) = socket();
        let stopped = Runner::new(cfg).start(move |context| async move {
            let completed = fd.clone();
            let (recv, sync) = spawn(&context, move |context| async move {
                let mut recv = register_recv(completed.clone());
                assert!(futures::poll!(&mut recv).is_pending());
                let (blob, _) = context.open("partition", b"completed").await.unwrap();
                blob.write_at(0, b"done", WriteOptions::default())
                    .await
                    .unwrap();
                let sync = blob.start_sync().await;
                let write = blob.write_at(0, b"sync0", WriteOptions::SYNC);
                assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                drop(register_recv(completed));
                (recv, sync)
            })
            .await
            .unwrap();

            // Only the detached sync outlives its task successfully.
            assert!(matches!(recv.await, Err(Error::Closed)));
            sync.await.unwrap();

            // Occupy both slots through shutdown. One task leaves a live
            // receive and more than one batch of unobserved writes.
            let (entered, entering) = oneshot::channel();
            spawn(&context, move |context| async move {
                let (blob, _) = context.open("partition", b"active").await.unwrap();
                blob.write_at(0, b"live", WriteOptions::default())
                    .await
                    .unwrap();
                let write = blob.write_at(0, b"sync1", WriteOptions::SYNC);
                assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                for index in 0..300u64 {
                    let write = blob.write_at(5 + index * 7, b"durable", WriteOptions::SYNC);
                    assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                }

                let _recv = register_recv(fd);
                entered.send(()).unwrap();
                pending::<()>().await;
            });

            occupy(&context).await;
            entering.await.unwrap();
            for _ in 0..64 {
                let payload = DropCount(queued_drops.clone());
                spawn(&context, move |_| async move {
                    let _payload = payload;
                    pending::<()>().await;
                });
            }

            // Retiring a write can also queue a descriptor close.
            let queued = context.shared.blocking.state().queue.tasks.len();
            assert_eq!(queued, 64);
            services(&context)
        });

        assert_eq!(drops.load(Ordering::SeqCst), 64);
        assert_stopped(stopped);
        assert_blob(&directory, b"completed", b"sync0");
        let mut expected = b"sync1".to_vec();
        expected.extend(b"durable".repeat(300));
        assert_blob(&directory, b"active", &expected);
        fs::remove_dir_all(directory).unwrap();
    }

    /// A first failure during cleanup still reaches the runner.
    #[test]
    fn test_blocking_io_worker_cleanup_failure_fails_the_runner() {
        let (keep, kept) = mpsc::channel();
        expect_io_failure(config(), |context| async move {
            spawn(&context, move |_| async move {
                let (send, registered) = mpsc::channel();
                let _recv = wake_io(waker(Arc::new(Register(send))));
                let silent = registered.recv_timeout(TEST_TIMEOUT).unwrap();
                assert!(keep.send(silent).is_ok());
            })
            .await
            .unwrap();
            42
        });

        let (recv, _peer) = kept.recv_timeout(TEST_TIMEOUT).unwrap();
        assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
    }

    #[test]
    fn test_failed_blocking_io_worker_finishes_queued_writes_in_send_order() {
        // Depth one makes admission order visible at a single offset.
        let cfg = config().with_storage_queue_depth(NZU32!(1));
        let directory = cfg.storage_directory().clone();
        let sized_path = directory
            .join("partition")
            .join(commonware_formatting::hex(b"sized"));
        let task_path = sized_path.clone();
        let (synced, syncing) = mpsc::channel();
        expect_io_failure(cfg, |context| async move {
            spawn(&context, move |context| async move {
                let (blob, _) = context.open("partition", b"queued").await.unwrap();
                let (sized, _) = context.open("partition", b"sized").await.unwrap();
                let header_len = fs::metadata(&task_path).unwrap().len();
                let (_held, release) = hold_io(false);

                // Pad the stale forward to a full turn so its failing wake
                // leaves the older write in the worker's taken inbox.
                let mailbox = &context.shared.blocking_io;
                let (fail, failed) = mpsc::channel();
                let (waker, failing) = signal(Some(failed), true);
                let (sender, mut receiver) = oneshot::channel();
                observe(&mut receiver, &waker);
                assert!(
                    mailbox
                        .send(Message::Forward(stale_waiter(), sender))
                        .is_ok()
                );
                for _ in 1..BATCH_SIZE {
                    assert!(mailbox.send(Message::Cancel(stale_waiter())).is_ok());
                }

                let older = blob.write_at(0, b"older", WriteOptions::default());
                assert!(older.now_or_never().is_none());
                drop(release);
                failing.recv_timeout(TEST_TIMEOUT).unwrap();
                assert!(!mailbox.has_mail());

                // Cleanup must drain that inbox before this mailbox batch.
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
        });

        assert_blob(&directory, b"queued", b"newer");
        let (header_len, sync) = syncing.recv_timeout(TEST_TIMEOUT).unwrap();
        assert_eq!(fs::metadata(sized_path).unwrap().len(), header_len + 12345);
        assert!(matches!(sync.now_or_never(), Some(Ok(()))));
        fs::remove_dir_all(directory).unwrap();
    }

    #[rstest::rstest]
    #[case::borrow_local(false)]
    #[case::separate_panics(true)]
    fn test_failed_blocking_io_worker_disposes_discarded_proxy_messages_unborrowed(
        #[case] fail: bool,
    ) {
        let request = Probe::new(fail);
        let observer = Probe::new(fail);
        let bytes = Bytes::from_owner(DiscardedBytes(request.clone()));
        let waker = waker(observer.clone());

        // Keep the observer's receiver alive even if the root aborts the task
        // before the failed blocking I/O worker discards the send.
        let (keep, kept) = mpsc::channel();
        expect_io_failure(config(), |context| async move {
            spawn(&context, move |_| async move {
                let (_held, release) = hold_io(true);
                let mut send = register_send(bytes);
                observe(&mut send, &waker);
                assert!(keep.send(send).is_ok());

                // A discarded admission can also have a queued release.
                drop(register_send(Bytes::from_static(b"y")));
                drop(release);
                pending::<()>().await;
            });

            pending::<()>().await;
        });

        assert_eq!(request.count.load(Ordering::SeqCst), 1);
        assert_eq!(observer.count.load(Ordering::SeqCst), 1);
        drop(kept);
    }

    #[test]
    fn test_failed_blocking_io_worker_reports_before_its_cleanup_finishes() {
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

        expect_io_failure(config(), |context| async move {
            let _notify = OnDrop::new(move || {
                let _ = ended.send(());
            });
            spawn(&context, move |_| async move {
                let _sync = start_sync(SyncRequest::new(file));
                let (waker, waking) = signal(None, true);
                let _recv = wake_io(waker);
                waking.recv_timeout(TEST_TIMEOUT).unwrap();
                let _ = armed.send(());
                pending::<()>().await;
            });

            pending::<()>().await;
        });

        assert!(
            holder.join().unwrap(),
            "failure reported only after cleanup"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    /// The runner does not return until the blocking I/O worker exits, even
    /// after every task and blocking thread has finished and worker zero has
    /// reached the join.
    #[test]
    fn test_runner_waits_for_the_blocking_io_worker() {
        let (metadata, received) = mpsc::channel();
        let released = Arc::new(AtomicBool::new(false));

        // The runner thread signals right before it joins the blocking I/O
        // worker, and checks on return that the test released that worker.
        let (runner, joining) = spawn_io_join_waiter({
            let released = released.clone();
            move || {
                Runner::new(config()).start(|context| async move {
                    // The blocking I/O worker stays inside a waker until the
                    // returned sender drops.
                    let release = spawn(&context, |_| async { hold_io(false).1 })
                        .await
                        .unwrap();

                    metadata.send((release, services(&context))).unwrap();
                });

                assert!(
                    released.load(Ordering::Acquire),
                    "runner returned before the blocking I/O worker was released"
                );
            }
        });

        // The blocking I/O worker is still held after all tasks and blocking
        // threads have finished and worker zero has reached the I/O join.
        let (release, (pool, shared)) = received.recv_timeout(TEST_TIMEOUT).unwrap();
        joining
            .recv_timeout(TEST_TIMEOUT)
            .expect("the runner must wait to join the blocking I/O worker");

        {
            let state = pool.state();
            assert!(state.closed && state.reservations == 0 && state.threads == 0);
        }

        assert!(!runner.is_finished());
        assert!(shared.upgrade().is_some());

        // Releasing the blocking I/O worker lets the runner finish and drop
        // every service.
        released.store(true, Ordering::Release);
        drop(release);
        runner.join().unwrap();
        assert_stopped((pool, shared));
    }

    #[test]
    fn test_failed_blocking_io_worker_closes_blocking_tasks_io() {
        let cfg = config();
        let directory = cfg.storage_directory().clone();
        let (observed, result) = mpsc::channel();
        expect_io_failure(cfg, |context| async move {
            // Delay this task's first request until after mailbox closure.
            let (go, going) = mpsc::channel();
            let (entered, entering) = oneshot::channel();
            spawn(&context, move |_| async move {
                entered.send(()).unwrap();
                going.recv_timeout(TEST_TIMEOUT).unwrap();
                let (fd, _peer) = socket();
                let recv = register_recv(fd);
                observed
                    .send(matches!(recv.now_or_never(), Some(Err(Error::Closed))))
                    .unwrap();
            });

            entering.await.unwrap();
            spawn(&context, move |context| async move {
                let (blob, _) = context.open("partition", b"failing").await.unwrap();
                blob.write_at(0, b"dirty", WriteOptions::default())
                    .await
                    .unwrap();
                let (fd, _peer) = socket();
                let mut waiting = register_recv(fd.clone());
                let (other_fd, _other_peer) = socket();
                let other = register_recv(other_fd);

                // Poll without yielding to the abort triggered by the failure.
                let (waker, _waking) = signal(None, true);
                let _recv = wake_io(waker);
                let closed = poll_until_ready(&mut waiting, "the failed worker's closure");
                assert!(matches!(closed, Err(Error::Closed)));
                drop(other);
                spin_until(|| !context.shared.blocking_io.is_open(), "mailbox closure");

                let recv = register_recv(fd);
                assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
                let synced = blob.start_sync().await.now_or_never();
                assert!(matches!(synced, Some(Err(Error::Closed))));
                go.send(()).unwrap();
                pending::<()>().await;
            });

            pending::<()>().await;
        });

        assert!(result.recv_timeout(TEST_TIMEOUT).unwrap());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_released_ticket_reports_closure_before_the_worker_applies_it() {
        Runner::new(config()).start(|context| async move {
            let (fd, _peer) = socket();
            let observed = fd.clone();
            let (mut pending, completed, release) = spawn(&context, move |_| async move {
                let (completed, release) = hold_io(false);
                let mut recv = register_recv(fd);
                assert!(futures::poll!(&mut recv).is_pending());
                (recv, completed, release)
            })
            .await
            .unwrap();

            // The handle can finish before the root releases its tickets.
            until_blocking(&context, |state| state.reservations == 0).await;
            assert!(matches!(
                futures::poll!(&mut pending),
                Poll::Ready(Err(Error::Closed))
            ));

            // The result that triggered the hold arrived before root exit, but
            // it was never observed and must also report closure.
            drop(release);
            assert!(matches!(completed.await, Err(Error::Closed)));
            until_blocking(&context, |_| Arc::strong_count(&observed) == 1).await;
        });
    }

    #[test]
    fn test_blocking_task_unwind_contains_a_pending_operations_waker_destructor() {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            let unwinding = Arc::new(Mutex::new(None));
            let observed = unwinding.clone();
            let task = spawn(&context, move |_| async move {
                // Only this thread can destroy the waker while I/O is held.
                let (_held, _release) = hold_io(false);
                let (_recv, _peer) = failing_recv(observed);
                panic!("blocking task panicked");
            });

            assert!(matches!(task.await, Err(Error::Exited)));
            assert_eq!(*unwinding.lock(), Some(true));
        });
    }

    #[test]
    fn test_blocking_task_unwind_contains_a_replaced_waker_destructor() {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            let unwinding = Arc::new(Mutex::new(None));
            let observed = unwinding.clone();
            let closed = Arc::new(AtomicBool::new(false));
            let reported = closed.clone();
            let task = spawn(&context, move |_| async move {
                let (recv, _peer) = failing_recv(observed);
                let _poll = FinalPoll(recv, reported);
                panic!("blocking task panicked");
            });

            assert!(matches!(task.await, Err(Error::Exited)));
            assert_eq!(*unwinding.lock(), Some(true));
            assert!(closed.load(Ordering::SeqCst));
        });
    }

    #[test]
    fn test_escaped_operation_polled_during_an_unwind_contains_its_waker_destructor() {
        let unwinding = Arc::new(Mutex::new(None));
        let observed = unwinding.clone();
        let (recv, _peer) = Runner::new(config()).start(|context| async move {
            spawn(&context, move |_| async move { failing_recv(observed) })
                .await
                .unwrap()
        });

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
            let (first, accept, sleep, root_waker) = spawn(&context, |context| async move {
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

            let second = spawn(&context, move |context| async move {
                assert!(!Local::current().unwrap().borrow().has_driver());

                // A stale waker cannot mark the new root ready.
                poll_fn(|cx| {
                    assert!(!root_waker.will_wake(cx.waker()));
                    root_waker.wake_by_ref();
                    assert!(!Local::current().unwrap().borrow().is_ready());
                    Poll::Ready(())
                })
                .await;

                let (mut accept, mut sleep) = (accept, sleep);
                assert!(matches!(futures::poll!(&mut accept), Poll::Ready(Err(_))));

                // The old sleep still belongs to its closed timers.
                let polled = poll_fn(|cx| {
                    Poll::Ready(catch_unwind(AssertUnwindSafe(|| sleep.poll_unpin(cx))))
                })
                .await;
                assert!(polled.is_err());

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
        let cfg = config().with_max_blocking_threads(NZU32!(1));
        let directory = cfg.storage_directory().clone();
        Runner::new(cfg).start(|context| async move {
            // Keep admission paused across every round. A completed write
            // could queue a close on the thread the next task must reuse.
            let release = spawn(&context, |_| async { hold_io(false).1 })
                .await
                .unwrap();
            until_blocking_idle(&context).await;

            let mut escaped = Vec::new();
            let mut threads = HashSet::new();
            for round in 0..4u8 {
                let (thread, write) = spawn(&context, move |context| async move {
                    let (blob, _) = context.open("partition", &[round]).await.unwrap();
                    let mut write =
                        async move { blob.write_at(0, b"durable", WriteOptions::SYNC).await }
                            .boxed();

                    assert!(futures::poll!(&mut write).is_pending());
                    let write = (round % 2 == 1).then_some(write);
                    (thread::current().id(), write)
                })
                .await
                .unwrap();

                threads.insert(thread);
                escaped.extend(write);
                until_blocking_idle(&context).await;
            }

            assert_eq!(threads.len(), 1);
            drop(release);

            // Escaped writes report closure while their I/O continues.
            for write in escaped {
                assert!(write.await.is_err());
            }
        });

        // Shutdown waited for every write.
        for round in 0..4u8 {
            assert_blob(&directory, &[round], b"durable");
        }

        fs::remove_dir_all(directory).unwrap();
    }

    /// Closes can share a thread running a storage job. A thread running
    /// a user task might itself be waiting for a close.
    #[test]
    fn test_closes_share_a_worker_unless_a_task_can_claim_it() {
        Runner::new(config()).start(|context| async move {
            // One storage thread is guaranteed to come back for the closes.
            // Keep it busy until the whole burst is in the queue.
            let release = context.shared.pause_storage().await;
            for _ in 0..64 {
                context.shared.retire(|| {});
            }

            {
                let state = context.shared.blocking.state();
                assert_eq!((state.threads, state.queue.len()), (1, 64));
            }

            release.send(()).unwrap();
            until_blocking_idle(&context).await;

            // Give the same thread to a task that only the close can release.
            // The pool must start another thread to break the dependency.
            let (release, busy) = hold_thread(&context).await;
            context.shared.retire(move || release.send(()).unwrap());

            busy.await.unwrap();
        });
    }

    /// All cold readers can wait on one descriptor job. The reader that
    /// submitted it may disappear without cancelling it or delaying the others.
    #[test]
    fn test_concurrent_direct_reads_share_the_open_job() {
        Runner::new(config().with_max_blocking_threads(NZU32!(1))).start(|context| async move {
            let (blob, _) = context.open("p", b"blob").await.unwrap();
            blob.write_at(0, b"ok", WriteOptions::SYNC).await.unwrap();

            // Keep the descriptor job queued so every first poll observes
            // the same unopened descriptor.
            let release = context.shared.pause_storage().await;
            let mut reads: Vec<_> = (0..16)
                .map(|_| Box::pin(blob.read_at(0, 2, ReadOptions::DONT_CACHE)))
                .collect();
            for read in &mut reads {
                assert!(futures::poll!(read).is_pending());
            }

            assert_eq!(context.shared.blocking.state().queue.len(), 1);

            // Cancel the submitter before any job can run. The other readers
            // must still receive the result and register their own reads.
            drop(reads.remove(0));
            release.send(()).unwrap();

            for read in reads {
                assert_eq!(read.await.unwrap().coalesce().as_ref(), b"ok");
            }
        });
    }

    /// A failed first thread start must not run a namespace operation or
    /// destroy a retired file on the ring worker. Shutdown owns the last retry.
    #[test]
    fn test_storage_thread_start_failure() {
        let closed = Arc::new(AtomicBool::new(false));
        let observed = closed.clone();

        Runner::new(config().with_min_blocking_threads(0)).start(|context| async move {
            // Running the scan inline would report a missing partition.
            // The caller must see the thread launch error instead.
            {
                let _fault = inject_worker_fault(
                    FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
                    WorkerFault::Launch,
                );

                assert!(matches!(context.scan("missing").await, Err(Error::Io(_))));
            }

            // A close has no caller to handle rejection. Leave it queued
            // with no worker and no later submission to retry the launch.
            let _fault = inject_worker_fault(
                FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
                WorkerFault::Launch,
            );
            let worker = closed.clone();
            context
                .shared
                .retire(move || worker.store(true, Ordering::Release));

            assert!(!closed.load(Ordering::Acquire));
        });

        // The runner must finish the deferred close before returning.
        assert!(observed.load(Ordering::Acquire));
    }

    /// A factory accepted before shutdown can wait for a hold owned by cleanup.
    #[test]
    fn test_shutdown_drains_closes_while_waiting_for_a_reservation() {
        let waiter =
            Runner::new(config().with_min_blocking_threads(0)).start(|context| async move {
                let workers = &context.shared.blocking;
                let reservation = workers.reserve().unwrap();

                // Leave the close for shutdown by failing the only launch.
                let (send, receive) = mpsc::channel();
                let _fault = inject_worker_fault(
                    FaultKey::Blocking(Arc::downgrade(workers)),
                    WorkerFault::Launch,
                );
                context.shared.retire(move || {
                    let _ = send.send(());
                });

                assert_eq!(workers.state().threads, 0);

                // Model a factory that cannot finish until the close releases
                // its hold. Release the reservation even on timeout so a
                // regression fails the test without hanging the runner.
                thread::spawn(move || {
                    let result = receive.recv_timeout(TEST_TIMEOUT);
                    drop(reservation);

                    result.unwrap();
                })
            });

        waiter.join().unwrap();
    }

    /// A failed worker launch must deliver its error and release all turns.
    #[test]
    fn test_batch_launch_failure_releases_partitions() {
        Runner::new(config().with_min_blocking_threads(0)).start(|context| async move {
            let batch = {
                let _fault = inject_worker_fault(
                    FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
                    WorkerFault::Launch,
                );
                context
                    .start_remove_many(vec![("a".into(), vec![0]), ("b".into(), vec![1])], None)
                    .await
            };
            assert!(matches!(batch.await, Err(Error::Io(_))));
            for partition in ["a", "b"] {
                assert!(matches!(
                    context.scan(partition).await,
                    Err(Error::PartitionMissing(_))
                ));
            }
        });
    }

    /// A burst of closes after registration ends needs no new thread.
    #[test]
    fn test_closed_registry_drains_without_new_threads() {
        let finished = Arc::new(AtomicUsize::new(0));
        let count = finished.clone();

        Runner::new(config().with_min_blocking_threads(0)).start(|context| async move {
            let workers = &context.shared.blocking;
            workers.close();

            // Model a burst of last references released by worker cleanup
            // after shutdown has stopped accepting new tasks.
            for _ in 0..64 {
                let count = count.clone();
                context.shared.retire(move || {
                    count.fetch_add(1, Ordering::Relaxed);
                });
            }

            let state = workers.state();
            assert_eq!((state.threads, state.queue.len()), (0, 64));
        });

        // The runner drained every close without starting a helper.
        assert_eq!(finished.load(Ordering::Relaxed), 64);
    }

    #[test]
    fn test_blocking_thread_that_takes_a_task_while_listed_withdraws() {
        Runner::new(config()).start(|context| async move {
            spawn(&context, |_| async {}).await.unwrap();

            until_blocking_idle(&context).await;

            // Queue without taking the idle entry, then simulate a late wake.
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
                state.queue.push(blocking::Work::Task(launch));
                state.idle[0].unpark();
            }

            entering.await.unwrap();
            assert!(pool.state().idle.is_empty());
            release.send(()).unwrap();
            until_blocking_idle(&context).await;
        });
    }

    #[test]
    fn test_blocking_spawn_wakes_the_most_recently_idle_thread() {
        Runner::new(config()).start(|context| async move {
            let (first, one) = hold_thread(&context).await;
            let (second, two) = hold_thread(&context).await;
            first.send(()).unwrap();
            let earlier = one.await.unwrap();
            until_blocking(&context, |state| state.idle.len() == 1).await;

            second.send(()).unwrap();
            let later = two.await.unwrap();
            assert_ne!(earlier, later);
            until_blocking(&context, |state| state.idle.len() == 2).await;

            let next = spawn(&context, |_| async { thread::current().id() });
            assert_eq!(next.await.unwrap(), later);
        });
    }

    /// Interleave a spare worker, a worker with a free task slot and
    /// the shutdown drain. Each takes the oldest work it can run.
    #[test]
    fn test_queue_takes_oldest_eligible_work() {
        Runner::new(config()).start(|context| async move {
            let task = || {
                blocking::Work::Task(Launch {
                    task: Box::pin(async {}),
                    shared: context.shared.clone(),
                    reservation: context.shared.blocking.reserve().unwrap(),
                })
            };
            let job = || blocking::Work::Job(Box::new(|_| {}));
            let close = || blocking::Work::Close(Box::new(|_| {}));

            // Mix all three kinds so taking an eligible item can leave
            // older work at the front of either of the other queues.
            let mut queue = blocking::Queue::default();
            for work in [
                task(),
                job(),
                close(),
                task(),
                close(),
                job(),
                task(),
                close(),
            ] {
                queue.push(work);
            }

            // A spare worker can bypass a task, but the task still
            // precedes the next close when a slot becomes available.
            assert!(matches!(queue.pop(false), Some(blocking::Work::Job(_))));
            assert!(matches!(queue.pop(true), Some(blocking::Work::Task(_))));
            assert!(matches!(queue.pop(true), Some(blocking::Work::Close(_))));
            assert!(matches!(queue.pop(false), Some(blocking::Work::Close(_))));

            // Shutdown can take the last close past a task and a job.
            assert!(queue.take_close().is_some());
            assert!(queue.take_close().is_none());

            // The skipped work retains its order. Once only a task remains,
            // the spare has nothing to do until a task slot opens.
            assert!(matches!(queue.pop(true), Some(blocking::Work::Task(_))));
            assert!(matches!(queue.pop(true), Some(blocking::Work::Job(_))));
            assert!(queue.pop(false).is_none());
            assert!(matches!(queue.pop(true), Some(blocking::Work::Task(_))));
            assert!(queue.is_empty());
        });
    }

    /// At the task limit only storage can use an idle thread. When the
    /// first task ends, the next one must still leave storage reachable.
    #[test]
    fn test_saturated_pool_skips_waiting_tasks() {
        Runner::new(config().with_max_blocking_threads(NZU32!(1))).start(|context| async move {
            let (release, first) = hold_thread(&context).await;
            let pool = &context.shared.blocking;

            // Stand in for the idle storage thread so an incorrect wake
            // cannot race the assertion by immediately parking again.
            let parker = Parker::new();
            let seen = parker.observe();
            pool.state().idle.push(parker.unparker());

            // The second task has no slot. Enqueuing it must leave the
            // spare asleep and available for storage.
            let (entered, entering) = oneshot::channel();
            let (finish, finished) = mpsc::channel();
            let second = spawn(&context, move |_| async move {
                entered.send(()).unwrap();
                finished.recv_timeout(TEST_TIMEOUT).unwrap();
            });

            pool.state().withdraw(&parker);

            assert_eq!(parker.observe(), seen);

            // A synchronous wait here also prevents the driver from making
            // progress on behalf of the blocking pool.
            let third = spawn(&context, |_| async {});
            let storage = || {
                let (sent, received) = mpsc::channel();
                context
                    .shared
                    .submit_job(move |result| sent.send(result).unwrap());
                received.recv_timeout(TEST_TIMEOUT).unwrap().unwrap();
            };

            // Storage bypasses both queued tasks without starting either.
            storage();

            assert_eq!(pool.state().queue.tasks.len(), 2);

            // Transfer the only task slot. The spare must still serve
            // storage while the third task waits.
            release.send(()).unwrap();
            first.await.unwrap();
            entering.await.unwrap();
            storage();

            assert_eq!(pool.state().queue.tasks.len(), 1);

            finish.send(()).unwrap();
            second.await.unwrap();
            third.await.unwrap();
        });
    }

    /// Aborted queued tasks keep their captures until a thread takes them.
    #[test]
    fn test_blocking_tasks_beyond_the_limit_run_in_submission_order() {
        let cfg = config()
            .with_min_blocking_threads(1)
            .with_max_blocking_threads(NZU32!(1));

        Runner::new(cfg).start(|context| async move {
            let (release, first) = hold_thread(&context).await;
            let order = Arc::new(Mutex::new(Vec::new()));
            let spawn_queued = |index| {
                let order = order.clone();
                spawn(&context, move |_| async move {
                    order.lock().push(index);
                    thread::current().id()
                })
            };

            let first_queued = spawn_queued(0);
            let drops = Arc::new(AtomicUsize::new(0));
            let capture = DropCount(drops.clone());
            let polled = Arc::new(AtomicBool::new(false));
            let ran = polled.clone();
            let mut aborted = spawn(&context, move |_| async move {
                let _capture = capture;
                ran.store(true, Ordering::SeqCst);
            });

            let second_queued = spawn_queued(1);
            let third_queued = spawn_queued(2);
            aborted.abort();

            // A dedicated task does not wait for the occupied blocking thread.
            let dedicated = context.child("dedicated").dedicated();
            dedicated.spawn(|_| async {}).await.unwrap();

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
                let (thread, last_busy) = spawn(&context, |_| async {
                    (thread::current().id(), Instant::now())
                })
                .await
                .unwrap();

                threads.insert(thread);

                until_blocking(&context, |state| {
                    state.reservations == 0 && state.threads == 0
                })
                .await;
                assert!(last_busy.elapsed() >= keep_alive);
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.idle.len()), (0, 0));
            }

            assert_eq!(threads.len(), 2);
        });
    }

    #[test]
    fn test_blocking_thread_tls_persists_across_tasks_and_drops_on_thread_exit() {
        let cfg = config()
            .with_max_blocking_threads(NZU32!(1))
            .with_blocking_keep_alive(NZDuration!(Duration::from_millis(10)));
        Runner::new(cfg).start(|context| async move {
            let (done, exited) = mpsc::channel();
            let dropped = Arc::new(AtomicBool::new(false));
            let guard = TlsGuard {
                dropped: dropped.clone(),
                done,
            };
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel();

            // Queue the second task before the only thread can go idle.
            let first = spawn(&context, move |_| async move {
                assert!(TLS.replace(Some((1, guard))).is_none());
                entered.send(()).unwrap();
                released.recv_timeout(TEST_TIMEOUT).unwrap();
                thread::current().id()
            });

            entering.await.unwrap();
            let second = spawn(&context, move |_| async move {
                assert!(!dropped.load(Ordering::SeqCst));
                TLS.with_borrow_mut(|slot| {
                    let (count, _) = slot.as_mut().unwrap();
                    *count += 1;
                    (thread::current().id(), *count)
                })
            });

            release.send(()).unwrap();
            let id = first.await.unwrap();
            assert_eq!(second.await.unwrap(), (id, 2));

            // Native TLS destruction can follow the thread count reaching zero.
            until_blocking(&context, |state| state.threads == 0).await;
            assert_eq!(exited.recv_timeout(TEST_TIMEOUT).unwrap(), (id, true));
        });
    }

    #[test]
    fn test_keep_alive_past_the_clock_never_expires() {
        let cfg = config()
            .with_max_blocking_threads(NZU32!(1))
            .with_blocking_keep_alive(NZDuration!(Duration::MAX));
        Runner::new(cfg).start(|context| async move {
            let mut threads = HashSet::new();
            for _ in 0..2 {
                let thread = spawn(&context, |_| async { thread::current().id() })
                    .await
                    .unwrap();

                threads.insert(thread);
                until_blocking_idle(&context).await;
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.threads), (1, 1));
            }

            assert_eq!(threads.len(), 1);
        });
    }

    #[test]
    fn test_woken_idle_blocking_thread_keeps_its_first_deadline() {
        let keep_alive = Duration::from_millis(60);
        let cfg = config().with_blocking_keep_alive(NZDuration!(keep_alive));
        Runner::new(cfg).start(|context| async move {
            let last_busy = spawn(&context, |_| async { Instant::now() }).await.unwrap();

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

    /// The runner waits in `Pool::wait` for a blocking thread that has given up
    /// its slot to exit, even though every task has finished.
    #[test]
    fn test_runner_waits_for_blocking_threads_to_exit() {
        let (paused, pausing) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (metadata, received) = mpsc::channel();
        let exited = Arc::new(AtomicBool::new(false));

        // The runner thread signals when it waits for the pool, and checks on
        // return that the test released the held thread.
        let (runner, waiting) = spawn_waiter({
            let exited = exited.clone();
            move || {
                let fault = Runner::new(config()).start(|context| async move {
                    // Start one blocking thread and let it go idle.
                    spawn(&context, |_| async {}).await.unwrap();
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
                });

                assert!(
                    exited.load(Ordering::Acquire),
                    "runner returned before the blocking thread was released"
                );

                fault
            }
        });

        // The held thread has not exited, so the runner blocks in `Pool::wait`,
        // although every task has finished.
        let pool = received.recv_timeout(TEST_TIMEOUT).unwrap();
        pausing.recv_timeout(TEST_TIMEOUT).unwrap();
        waiting
            .recv_timeout(TEST_TIMEOUT)
            .expect("the runner must wait for blocking threads to exit");

        // The thread gave up its slot but still counts as live.
        assert!(!runner.is_finished());
        {
            let state = pool.state();
            assert_eq!((state.reservations, state.slots, state.threads), (0, 0, 1));
        }

        // Releasing the thread lets it exit and the runner return.
        exited.store(true, Ordering::Release);
        release.send(()).unwrap();
        drop(runner.join().unwrap());
        assert_eq!(pool.state().threads, 0);
    }

    #[test]
    fn test_failed_blocking_worker_hands_queued_tasks_to_a_new_worker() {
        let cfg = config()
            .with_max_blocking_threads(NZU32!(1))
            .with_catch_panics(true);

        Runner::new(cfg).start(|context| async move {
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel::<()>();
            let drops = Arc::new(AtomicUsize::new(0));
            let payloads = drops.clone();
            let failure = OnDrop::new(move || {
                entered.send(thread::current().id()).unwrap();
                let _ = released.recv_timeout(TEST_TIMEOUT);
                panic_any(PanicPayload {
                    drops: payloads,
                    panics: true,
                });
            });

            let waker = waker(Arc::new(failure));
            let failed = spawn(&context, move |_| async move {
                Local::current().unwrap().borrow_mut().defer_drop(waker);
            });

            let thread = entering.await.unwrap();
            let queued = spawn(&context, |_| async { thread::current().id() });

            assert_eq!(context.shared.blocking.state().queue.len(), 1);
            release.send(()).unwrap();
            failed.await.unwrap();

            // A second panic in the payload destructor must not strand work.
            select! {
                ran = queued => assert_eq!(ran.unwrap(), thread),
                _ = context.sleep(TEST_TIMEOUT) => panic!("the queued blocking task was stranded"),
            }

            assert_eq!(drops.load(Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn test_uncaught_blocking_worker_callback_failure_fails_the_runner() {
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_catch_panics(false)).start(|context| async move {
                spawn(&context, |_| async { fail_callback() })
                    .await
                    .unwrap();
                until_blocking(&context, |state| state.reservations == 0).await;
                42
            })
        }));

        let panic = result.expect_err("an uncaught blocking worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("injected worker failure"));
    }

    /// A blocking worker that fails with its task still pending destroys the
    /// task while the task's proxy is still on the thread, so a sync that the
    /// task's destruction starts reaches the blocking I/O worker, which
    /// finishes it before the runner returns.
    #[test]
    fn test_failed_blocking_worker_hands_over_io_of_its_tasks_destruction() {
        let (directory, file) = make_file("failed_worker_destruction");
        let (started, starting) = mpsc::channel();
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            let task = spawn(&context, move |_| async move {
                // Destroying the task starts a sync and hands it to the test.
                let _sync = OnDrop::new(move || {
                    let _ = started.send(start_sync(SyncRequest::new(file)));
                });

                // The worker fails once this poll returns.
                fail_callback();
                pending::<()>().await;
            });

            assert!(matches!(task.await, Err(Error::Closed)));
        });

        // The sync already finished when the runner returned.
        let sync = starting.recv_timeout(TEST_TIMEOUT).unwrap();
        assert!(matches!(sync.now_or_never(), Some(Ok(Ok(())))));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_failed_blocking_worker_is_replaced_on_its_thread() {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            let probe = || {
                spawn(&context, |context| async move {
                    context.sleep(Duration::from_millis(1)).await;
                    let (fd, mut peer) = socket();
                    peer.write_all(b"x").unwrap();
                    register_recv(fd).await.unwrap();
                    thread::current().id()
                })
            };

            let first = probe().await.unwrap();
            until_blocking_idle(&context).await;
            let panicked = spawn(&context, |_| async { panic!("blocking task panicked") });
            assert!(matches!(panicked.await, Err(Error::Exited)));
            until_blocking_idle(&context).await;
            assert_eq!(probe().await.unwrap(), first);
            until_blocking_idle(&context).await;

            // A callback failure replaces the worker on the same thread.
            spawn(&context, |_| async { fail_callback() })
                .await
                .unwrap();
            until_blocking_idle(&context).await;
            assert_eq!(probe().await.unwrap(), first);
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
            let name = |number: usize| format!("iou-block-{number}");
            assert_eq!(wave(&context, 3).await, (0..3).map(name).collect());
            until_blocking(&context, |state| {
                state.reservations == 0 && state.threads == 1 && state.idle.len() == 1
            })
            .await;

            let left = {
                let state = context.shared.blocking.state();
                state.numbers.iter().position(|taken| taken).unwrap()
            };

            let lowest = if left == 0 { 1 } else { 0 };
            assert_eq!(
                wave(&context, 2).await,
                HashSet::from([name(left), name(lowest)])
            );
        });
    }

    #[rstest::rstest]
    #[case::minimum(2, Duration::from_millis(10))]
    #[case::surplus(0, Duration::from_secs(60))]
    fn test_minimum_blocking_threads_start_with_the_runner_and_stay_idle(
        #[case] minimum: u32,
        #[case] keep_alive: Duration,
    ) {
        let cfg = config()
            .with_min_blocking_threads(minimum)
            .with_blocking_keep_alive(NZDuration!(keep_alive));
        let start = Instant::now();
        let stopped = Runner::new(cfg).start(|context| async move {
            let minimum = minimum as usize;
            assert_eq!(context.shared.blocking.state().slots, minimum);
            until_blocking(&context, |state| state.idle.len() == minimum).await;
            wave(&context, 4).await;

            if minimum > 0 {
                // Only the surplus threads may expire during this interval.
                until_blocking(&context, |state| {
                    state.reservations == 0 && state.threads == minimum
                })
                .await;
                context.sleep(keep_alive * 10).await;
            }

            until_blocking_idle(&context).await;
            let state = context.shared.blocking.state();
            let idle = if minimum > 0 { minimum } else { 4 };
            assert_eq!(
                (state.slots, state.threads, state.idle.len()),
                (idle, idle, idle)
            );
            services(&context)
        });

        // A surplus thread that missed the wake would wait for 60 seconds.
        assert!(start.elapsed() < Duration::from_secs(30));
        assert_stopped(stopped);
    }

    #[test]
    fn test_minimum_blocking_threads_take_tasks_spawned_by_the_root_factory() {
        let cfg = config().with_min_blocking_threads(1);
        Runner::new(cfg).start(|context| {
            {
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.threads, state.idle.len()), (1, 1, 1));
            }

            // Spawn synchronously, before the first root poll.
            let handle = spawn(&context, |_| async { thread_name().unwrap() });

            async move {
                assert_eq!(handle.await.unwrap(), "iou-block-0");
                let state = context.shared.blocking.state();
                assert_eq!((state.slots, state.threads), (1, 1));
            }
        });
    }

    #[test]
    fn test_minimum_blocking_thread_creation_failure_fails_the_runner() {
        let called = Cell::new(false);
        let state = Arc::new(Mutex::new(None));
        let observed = state.clone();
        let observer = OnDrop::new(move || {
            let panicking = thread::panicking();
            *observed.lock() = Some(panicking);
            if !panicking {
                panic!("root builder destructor failed");
            }
        });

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

    #[test]
    fn test_blocking_thread_creation_failure_panics_beside_a_running_thread() {
        Runner::new(config()).start(|context| async move {
            let (release, running) = hold_thread(&context).await;
            let _fault = inject_worker_fault(
                FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
                WorkerFault::Launch,
            );
            let result = catch_unwind(AssertUnwindSafe(|| {
                drop(spawn(&context, |_| async {}));
            }));

            let panic = result.expect_err("thread creation failure must panic in its caller");
            assert!(extract_panic_message(&*panic).contains("failed to spawn thread"));

            // Only the running thread and its reservation remain.
            {
                let state = context.shared.blocking.state();
                assert_eq!((state.reservations, state.queue.len()), (1, 0));
                assert_eq!((state.slots, state.threads), (1, 1));
            }

            release.send(()).unwrap();
            running.await.unwrap();
        });
    }

    /// An armed ring makes every park panic until the keep-alive expires.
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
        let next = catch_unwind(AssertUnwindSafe(|| {
            pool.next(&parker, 0, false, false, &cfg)
        }));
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
