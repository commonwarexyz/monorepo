//! A thread pool for one storage instance's synchronous filesystem calls.
//!
//! Opens, scans, and removals take turns in submission order. Releasing a
//! [`Turn`] moves the next directory job to the ready queue, even if its
//! caller never polls again. Reopen flushes and direct descriptor opens
//! go straight to the ready queue.
//!
//! Closing an unlinked file can take longer than unlinking it. Workers
//! alternate between ready jobs and deferred closes, with a separate
//! limit on background closes. An opener can help drain a backlog after
//! its turn. On descriptor exhaustion it can also run a queued close or
//! wait for a close already in progress. Even a lone worker can make
//! progress because it never waits for a queued job.
//!
//! Shutdown drains accepted work. If any files outlive the runner, one
//! worker stays to close them. Workers own only the [`Queue`], so they
//! cannot keep the [`Pool`] alive while waiting for work.

use crate::Error;
use commonware_utils::{
    bitmap::BitMap,
    channel::oneshot,
    sync::{Condvar, Mutex, MutexGuard},
};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::VecDeque,
    io, mem,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

/// Maximum number of workers taking closes from the background queue.
const CLOSE_LIMIT: usize = 2;

/// One synchronous filesystem operation or file close.
pub(super) type Job = Box<dyn FnOnce() + Send>;

/// Schedules filesystem jobs and file closes for one storage instance.
/// The same lock protects queued and running closes so a worker out of
/// descriptors can take a close or wait for one without missing its completion.
pub(super) struct Pool(Arc<Queue>);

struct Queue {
    /// Work queues and worker counts, updated together under one lock.
    state: Mutex<State>,
    /// Notifies shutdown to recheck whether all work has drained.
    drained: Condvar,
    /// Signals a completed close to workers retrying a descriptor allocation.
    reclaimed: Condvar,
    /// Maximum number of storage threads, including the resident.
    limit: usize,
    /// Maximum concurrent background closes. Below the thread limit
    /// unless the pool has only one worker.
    close_limit: usize,
    /// How long a surplus worker waits for work before it can retire.
    keep_alive: Duration,
    #[cfg(test)]
    fail_growth: AtomicBool,
}

/// Counts a foreground close until its descriptors drop. Workers short of
/// descriptors may wait for it, so the close must finish without waiting
/// for a directory turn or another job.
pub(super) struct ReclaimGuard(Arc<Queue>);

impl ReclaimGuard {
    fn new(queue: &Arc<Queue>, state: &mut State) -> Self {
        state.reclaiming += 1;
        Self(queue.clone())
    }
}

impl Drop for ReclaimGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.reclaiming -= 1;
        self.0.reclaimed.notify_all();
    }
}

#[derive(Default)]
struct State {
    /// Foreground jobs in the order they became runnable.
    jobs: VecDeque<Job>,
    /// Deferred closes. Background workers take the oldest, helpers the newest.
    closes: VecDeque<Job>,
    /// Background closes counting against [`Queue::close_limit`].
    closing: usize,
    /// Foreground closes tracked by [`ReclaimGuard`], outside the background limit.
    reclaiming: usize,
    /// Whether to take a close next when both queues have runnable work.
    prefer_close: bool,
    /// Successors of the current directory job, in submission order.
    /// `None` means the next submission can take the turn immediately.
    waiting: Option<VecDeque<Job>>,
    /// Workers started or reserved for spawning, including idle workers.
    threads: usize,
    /// Set bits identify worker numbers in use or reserved for spawning.
    numbers: BitMap,
    /// Workers running a job or a close.
    busy: usize,
    /// Whether shutdown has stopped new submissions. Closes are still accepted.
    closed: bool,
    /// Parked workers in the order they went idle.
    idle: Vec<thread::Thread>,
    /// Blob opens whose final close has yet to be queued. Each keeps the
    /// resident worker alive, even after shutdown.
    files: usize,
}

impl State {
    /// Reserve the lowest free thread number while holding the queue lock.
    fn reserve(&mut self) -> u64 {
        let free = self.numbers.iter().position(|taken| !taken);
        let number = if let Some(index) = free {
            self.numbers.set(index as u64, true);
            index as u64
        } else {
            self.numbers.push(true);
            self.numbers.len() - 1
        };

        self.threads += 1;
        number
    }

    /// Release the number on either a failed spawn or normal retirement.
    fn retire(&mut self, number: u64) {
        self.numbers.set(number, false);
        self.threads -= 1;
    }

    /// Number of jobs another worker could start immediately.
    fn ready(&self, close_limit: usize) -> usize {
        self.jobs.len() + self.closes.len().min(close_limit - self.closing)
    }

    /// Choose a job and whether it counts against the close limit.
    fn next(&mut self, close_limit: usize) -> Option<(Job, bool)> {
        if self.closing < close_limit
            && (self.prefer_close || self.jobs.is_empty())
            && let Some(close) = self.closes.pop_front()
        {
            self.closing += 1;
            self.prefer_close = false;
            return Some((close, true));
        }

        // Give a queued close the next opportunity after each foreground job.
        let job = self.jobs.pop_front()?;
        self.prefer_close = true;
        Some((job, false))
    }

    /// Let every idle worker recheck the shutdown condition.
    fn wake_all(&mut self) {
        for worker in self.idle.drain(..) {
            worker.unpark();
        }
    }
}

/// A directory operation releases its turn on every exit, including a panic.
pub(super) struct Turn {
    /// Queue whose next directory operation becomes eligible on drop.
    queue: Arc<Queue>,
    /// The worker will remain busy after releasing this turn.
    wake: bool,
}

impl Turn {
    /// Release the directory turn before closing a file. If a successor is
    /// waiting, wake an idle worker so it can start during the close.
    pub(super) fn release(mut self) {
        self.wake = true;
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut state = self.queue.state.lock();
        if let Some(job) = state.waiting.as_mut().unwrap().pop_front() {
            if self.wake {
                Queue::push(state, job);
            } else {
                // Returning directly to the work loop. Take the next job
                // there instead of waking a second worker to race this one.
                state.jobs.push_back(job);
            }
        } else {
            state.waiting = None;
        }
    }
}

impl Pool {
    /// Start one resident filesystem worker. The pool grows to at most `limit`
    /// workers and retires surplus workers after `keep_alive` of idle time.
    pub(super) fn start(limit: usize, keep_alive: Duration) -> Arc<Self> {
        assert!(limit > 0);
        let mut state = State::default();
        let resident = state.reserve();
        let queue = Arc::new(Queue {
            state: Mutex::new(state),
            drained: Condvar::new(),
            reclaimed: Condvar::new(),
            limit,
            close_limit: limit.saturating_sub(1).clamp(1, CLOSE_LIMIT),
            keep_alive,
            #[cfg(test)]
            fail_growth: AtomicBool::new(false),
        });

        queue
            .spawn(resident)
            .expect("failed to start storage worker");

        Arc::new(Self(queue))
    }

    /// Submit `f` through [Self::submit] on the first poll and await its result.
    /// Dropping the future leaves an accepted job in the pool. If `f` panics,
    /// the caller awaiting the result resumes the panic.
    pub(super) async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let (send, receive) = oneshot::channel();
        self.submit(move || {
            let _ = send.send(catch_unwind(AssertUnwindSafe(f)));
        })?;

        match receive.await.map_err(|_| Error::Closed)? {
            Ok(result) => result,
            Err(panic) => resume_unwind(panic),
        }
    }

    /// Queue `job` without taking a directory turn. It can run alongside
    /// directory operations. Returns `Ok(())` on acceptance or [`Error::Closed`]
    /// once shutdown starts. The job decides how to report completion.
    pub(super) fn submit(&self, job: impl FnOnce() + Send + 'static) -> Result<(), Error> {
        let state = self.0.state.lock();
        if state.closed {
            return Err(Error::Closed);
        }

        Queue::push(state, Box::new(job));
        Ok(())
    }

    /// Queue `f` behind all earlier opens, scans, and removals, including those
    /// in other partitions. As with [Self::submit], success means the pool
    /// accepted the job.
    ///
    /// Waiting jobs occupy no workers. When `f` starts, it owns the directory
    /// [Turn]. It can release the turn early to let the next job start while
    /// it closes a file.
    pub(super) fn submit_ordered(
        &self,
        f: impl FnOnce(Turn) + Send + 'static,
    ) -> Result<(), Error> {
        let queue = self.0.clone();
        let job: Job = Box::new(move || f(Turn { queue, wake: false }));
        let mut state = self.0.state.lock();
        if state.closed {
            return Err(Error::Closed);
        }

        // The first job owns the turn. Its successors become runnable
        // one at a time when the preceding turn is released.
        if let Some(waiting) = &mut state.waiting {
            waiting.push_back(job);
        } else {
            state.waiting = Some(VecDeque::new());
            Queue::push(state, job);
        }
        Ok(())
    }

    /// Claim the newest queued close for the opening worker, or return `None`
    /// if the available background slots cover the backlog. Run the close
    /// after releasing the directory turn and keep the guard until it finishes.
    pub(super) fn take_close(&self) -> Option<(Job, ReclaimGuard)> {
        let mut state = self.0.state.lock();
        if state.closes.len() <= self.0.close_limit - state.closing {
            return None;
        }

        let job = state.closes.pop_back()?;
        Some((job, ReclaimGuard::new(&self.0, &mut state)))
    }

    /// Register a close that this worker will perform after a removal. Acquire
    /// the guard before releasing the turn so the next job can wait for the
    /// descriptor. Drop it only after closing the file.
    pub(super) fn reclaiming(&self) -> ReclaimGuard {
        ReclaimGuard::new(&self.0, &mut self.0.state.lock())
    }

    /// Run `open` on the current worker. On `EMFILE` or `ENFILE`, close a queued
    /// file or wait for a close in progress before retrying. Allow at most one
    /// retry per close outstanding at the first failure, or one if none remain.
    ///
    /// The operation must be safe to repeat after partial progress and must
    /// report sync failures separately. A worker holding a [`ReclaimGuard`]
    /// could wait for its own close here.
    pub(super) fn retry_open<T>(
        &self,
        mut open: impl FnMut() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut remaining = usize::MAX;
        loop {
            match open() {
                Err(Error::Io(error) | Error::BlobOpenFailed(_, _, error))
                    if remaining != 0
                        && matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) =>
                {
                    remaining = self.recover_descriptor(remaining);
                }
                result => return result,
            }
        }
    }

    /// Give an outstanding close a chance to free a descriptor and return
    /// the number of retries remaining after the next attempt.
    #[cold]
    fn recover_descriptor(&self, remaining: usize) -> usize {
        let mut state = self.0.state.lock();
        let running = state.closing + state.reclaiming;

        // Each outstanding close allows one retry. New arrivals cannot
        // extend the budget. Retry once even with no work left because a
        // close may have finished between the failed syscall and this lock.
        let remaining = remaining
            .min(state.closes.len() + running)
            .saturating_sub(1);

        if let Some(close) = state.closes.pop_back() {
            // Even the only worker can reclaim a queued descriptor.
            let _guard = ReclaimGuard::new(&self.0, &mut state);
            drop(state);
            close();
        } else if running != 0 {
            // Only a completed close notifies this condition variable, and
            // parking_lot has no spurious wakes. The running count need not
            // fall since a worker can start another close before we resume.
            self.0.reclaimed.wait(&mut state);
        }

        remaining
    }

    /// Register an open before its job finishes. Each registration keeps the
    /// resident worker alive until [Self::close] queues the files for closing.
    pub(super) fn opened(&self) {
        self.0.state.lock().files += 1;
    }

    /// Retire one registered open and queue its files for closing, even after
    /// shutdown. A worker short of descriptors can drop `files` itself, so the
    /// destructor must never wait for a directory turn or another pool job.
    pub(super) fn close(&self, files: impl Send + 'static) {
        let mut state = self.0.state.lock();
        state.files -= 1;
        state.closes.push_back(Box::new(move || drop(files)));

        // One pickup starts the chain for the whole burst. Each worker
        // checks for more work before it enters a blocking call.
        if state.closing < self.0.close_limit && state.closes.len() == 1 {
            Queue::wake_one(state);
        }
    }

    /// Refuse new jobs and wait for accepted jobs and queued closes to finish.
    /// Blobs still in use keep one worker for their eventual closes without
    /// delaying the runner's return.
    pub(super) fn shutdown(&self) {
        let mut state = self.0.state.lock();
        state.closed = true;
        state.wake_all();

        // A waiting directory job always has a ready or running predecessor.
        // Only the resident stays if a file can still enqueue a close.
        while state.busy != 0
            || !state.jobs.is_empty()
            || !state.closes.is_empty()
            || state.threads > usize::from(state.files != 0)
        {
            self.0.drained.wait(&mut state);
        }

        assert!(state.waiting.is_none());
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.closed = true;
        state.wake_all();
    }
}

impl Queue {
    /// Queue a runnable foreground job and wake an idle worker if available.
    fn push(mut state: MutexGuard<'_, State>, job: Job) {
        state.jobs.push_back(job);
        Self::wake_one(state);
    }

    /// Wake the most recently parked worker, if any, so idle peers can retire.
    fn wake_one(mut state: MutexGuard<'_, State>) {
        if let Some(worker) = state.idle.pop() {
            drop(state);
            worker.unpark();
        }
    }

    /// Before entering a blocking call, pass on any backlog and keep one
    /// worker available for arrivals. Only filesystem workers grow the pool.
    fn schedule(self: &Arc<Self>, mut state: MutexGuard<'_, State>) {
        // A thread that is neither busy nor parked has already been
        // started or woken to take work. Count it before waking a peer.
        let picking_up = state.threads - state.busy - state.idle.len();

        if state.ready(self.close_limit) > picking_up
            && let Some(worker) = state.idle.pop()
        {
            drop(state);
            worker.unpark();
        } else if state.busy == state.threads && state.threads < self.limit && !state.closed {
            // Spawning is slow. Reserve the number under the lock, then
            // release the lock before asking the OS for another thread.
            let number = state.reserve();
            drop(state);

            // Failure to grow leaves the job for an existing worker.
            if let Err(error) = self.spawn(number) {
                let mut state = self.state.lock();
                state.retire(number);

                if state.ready(self.close_limit) > 0
                    && let Some(worker) = state.idle.pop()
                {
                    worker.unpark();
                }

                drop(state);
                self.drained.notify_all();
                tracing::warn!(%error, "failed to grow storage pool");
            }
        }
    }

    /// Start a storage worker with the reserved thread number.
    fn spawn(self: &Arc<Self>, number: u64) -> io::Result<()> {
        #[cfg(test)]
        if number != 0 && self.fail_growth.swap(false, Ordering::Relaxed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }

        let queue = self.clone();
        thread::Builder::new()
            .name(format!("iou-fs-{number}"))
            .spawn(move || queue.run(number))?;
        Ok(())
    }

    /// Run jobs until shutdown or idle retirement. Worker zero stays until
    /// the pool is closed, all jobs finish, and no file can queue another close.
    fn run(self: Arc<Self>, number: u64) {
        let resident = number == 0;
        let me = thread::current();
        let mut state = self.state.lock();

        loop {
            let idle = Instant::now();
            let (job, closing) = loop {
                if let Some(job) = state.next(self.close_limit) {
                    break job;
                }

                // Keep the last available worker while peers are busy.
                // Once sealed, only escaped handles can submit more closes.
                let retire = if state.closed {
                    !resident || (state.files == 0 && state.busy == 0)
                } else {
                    !resident && state.threads > state.busy + 1 && idle.elapsed() >= self.keep_alive
                };

                if retire {
                    state.retire(number);
                    self.drained.notify_all();
                    return;
                }

                // An unpark before park leaves a token. A timeout or
                // spurious wake can leave our entry on the idle list.
                state.idle.push(me.clone());
                drop(state);

                if resident {
                    thread::park();
                } else {
                    // The last available worker rechecks after busy peers
                    // finish. A zero timeout would spin while they run.
                    thread::park_timeout(self.keep_alive);
                }

                state = self.state.lock();
                if let Some(i) = state.idle.iter().position(|t| t.id() == me.id()) {
                    state.idle.swap_remove(i);
                }
            };

            // Account for this worker before deciding whether a peer
            // needs to pick up the next job.
            state.busy += 1;
            self.schedule(state);

            // A result receiver can run arbitrary wake code. Never lose a
            // worker or its slot to an observer's panic.
            if let Err(panic) = catch_unwind(AssertUnwindSafe(job)) {
                mem::forget(panic);
            }

            state = self.state.lock();
            state.busy -= 1;
            if closing {
                state.closing -= 1;
                self.reclaimed.notify_all();
            }

            // The resident and the thread draining the pool may have
            // waited for this job or a close it enqueued.
            if state.closed && state.busy == 0 && state.jobs.is_empty() && state.closes.is_empty() {
                state.wake_all();
                self.drained.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    const TIMEOUT: Duration = Duration::from_secs(10);

    impl Pool {
        /// A small pool for opens constructed directly by tests.
        pub(crate) fn new() -> Arc<Self> {
            Self::start(2, TIMEOUT)
        }

        /// Occupy a worker until the test releases it.
        pub(crate) async fn pause(&self) -> mpsc::Sender<()> {
            let (send, receive) = oneshot::channel();
            let (release, wait) = mpsc::channel();
            self.submit(move || {
                send.send(()).unwrap();
                wait.recv_timeout(TIMEOUT).unwrap();
            })
            .unwrap();

            receive.await.unwrap();
            release
        }
    }

    /// Descriptor exhaustion can reclaim queued files even with one worker.
    /// Replacement closes cannot extend the initial retry budget.
    #[rstest::rstest]
    #[case::permanent(libc::EIO, 1, 1)]
    #[case::already_closed(libc::EMFILE, 0, 2)]
    #[case::one_close(libc::ENFILE, 1, 2)]
    #[case::competing_opener(libc::EMFILE, 2, 3)]
    fn test_descriptor_pressure_retries_only_the_open(
        #[case] code: i32,
        #[case] files: usize,
        #[case] expected: usize,
    ) {
        // Leave all queued descriptors for the opener to reclaim.
        let pool = Pool::start(1, TIMEOUT);
        let release = futures::executor::block_on(pool.pause());
        let queue = || {
            let (send, receive) = mpsc::channel::<()>();
            pool.opened();
            pool.close(send);
            receive
        };
        let mut closed = (0..files).map(|_| queue()).collect::<Vec<_>>();

        let mut attempts = 0;
        let result: Result<(), Error> = pool.retry_open(|| {
            attempts += 1;
            assert!(attempts <= expected);

            // A competitor takes each freed descriptor and immediately
            // queues its own close. The opener must still return.
            if attempts > 1
                && let Some(file) = closed.pop()
            {
                assert_eq!(file.try_recv(), Err(mpsc::TryRecvError::Disconnected));
                closed.push(queue());
            }

            Err(io::Error::from_raw_os_error(code).into())
        });

        release.send(()).unwrap();
        assert!(matches!(result, Err(Error::Io(error)) if error.raw_os_error() == Some(code)));
        assert_eq!(attempts, expected);
        pool.shutdown();
    }

    /// A worker has already taken the last close. A caller that ran out
    /// of descriptors must give it a chance to release its file.
    #[rstest::rstest]
    #[case::background(false)]
    #[case::removal(true)]
    fn test_descriptor_pressure_during_close(#[case] removal: bool) {
        struct Closing {
            entered: mpsc::Sender<()>,
            wait: mpsc::Receiver<()>,
            _file: mpsc::Sender<()>,
        }

        impl Drop for Closing {
            fn drop(&mut self) {
                self.entered.send(()).unwrap();
                self.wait.recv_timeout(TIMEOUT).unwrap();
            }
        }

        // The last sender represents a descriptor owned by the running close.
        let pool = Pool::start(2, TIMEOUT);
        let (entered, started) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let (file, closed) = mpsc::channel();
        let close = Closing {
            entered,
            wait,
            _file: file,
        };

        // Both a removal and the background queue can own the final close.
        if removal {
            let worker = pool.clone();
            pool.submit(move || {
                let _guard = worker.reclaiming();
                drop(close);
            })
            .unwrap();
        } else {
            pool.opened();
            pool.close(close);
        }

        started.recv_timeout(TIMEOUT).unwrap();

        // Model the first failed allocation. The close can finish on
        // either side of the opener acquiring the pool lock.
        let mut attempts = 0;
        let result = pool.retry_open(|| {
            attempts += 1;
            if attempts == 1 {
                release.send(()).unwrap();
                return Err(io::Error::from_raw_os_error(libc::EMFILE).into());
            }

            assert_eq!(closed.try_recv(), Err(mpsc::TryRecvError::Disconnected));
            Ok(())
        });

        result.unwrap();
        assert_eq!(attempts, 2);
        pool.shutdown();
    }

    /// A failed start must return its slot. The resident can pick up
    /// queued work and retry growth before the next job blocks.
    #[test]
    fn test_failed_growth_preserves_queued_work() {
        // Fail the first spare thread and block the resident in its job.
        let pool = Pool::start(2, TIMEOUT);
        pool.0.fail_growth.store(true, Ordering::Relaxed);

        let (started, entered) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        pool.submit(move || {
            started.send(()).unwrap();
            gate.recv_timeout(TIMEOUT).unwrap();
        })
        .unwrap();

        entered.recv_timeout(TIMEOUT).unwrap();
        assert!(!pool.0.fail_growth.load(Ordering::Relaxed));
        assert_eq!(pool.0.state.lock().threads, 1);

        // No fresh submission is needed after releasing the resident.
        let (done, finished) = mpsc::channel();
        pool.submit(move || done.send(()).unwrap()).unwrap();
        release.send(()).unwrap();
        finished.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(pool.0.state.lock().threads, 2);
        pool.shutdown();
    }

    /// Blocking jobs grow the pool up to its limit. A waiting job
    /// needs no further submission, and surplus threads expire.
    #[test]
    fn test_growth_and_retirement() {
        // Block one more job than there are worker slots.
        let pool = Pool::start(3, Duration::from_millis(20));
        let (send, receive) = mpsc::channel();
        let mut gates = Vec::new();

        for i in 0..4 {
            let send = send.clone();
            let (release, wait) = mpsc::channel();
            gates.push(release);
            pool.submit(move || {
                send.send((i, thread::current().name().unwrap().to_owned()))
                    .unwrap();
                wait.recv_timeout(TIMEOUT).unwrap();
            })
            .unwrap();
        }

        // Pickup order can vary across threads. Names must be distinct
        // and bounded by the configured maximum.
        let (mut started, mut names): (Vec<_>, Vec<_>) = (0..3)
            .map(|_| receive.recv_timeout(TIMEOUT).unwrap())
            .unzip();

        names.sort_unstable();
        assert_eq!(names, ["iou-fs-0", "iou-fs-1", "iou-fs-2"]);
        started.sort_unstable();
        assert_eq!(started, [0, 1, 2]);
        assert_eq!(pool.0.state.lock().threads, 3);

        // The fourth job needs no new submission to start.
        gates.remove(0).send(()).unwrap();
        assert_eq!(receive.recv_timeout(TIMEOUT).unwrap().0, 3);

        // Once idle, only the resident should retain its number.
        for gate in gates {
            gate.send(()).unwrap();
        }

        let mut state = pool.0.state.lock();
        let deadline = Instant::now() + TIMEOUT;
        while state.threads > 1 {
            assert!(!pool.0.drained.wait_until(&mut state, deadline).timed_out());
        }
        assert_eq!(state.threads, 1);
        assert_eq!(state.numbers.iter().position(|used| !used), Some(1));
        drop(state);

        pool.shutdown();
        assert_eq!(pool.0.state.lock().threads, 0);
    }

    /// A backlog of closes cannot occupy every worker. The queued close
    /// still gets its turn after capacity becomes available.
    #[test]
    fn test_reclamation_leaves_room_for_the_directory() {
        struct Close(usize, mpsc::Sender<usize>, mpsc::Receiver<()>);

        impl Drop for Close {
            fn drop(&mut self) {
                self.1.send(self.0).unwrap();
                self.2.recv_timeout(TIMEOUT).unwrap();
            }
        }

        // Fill the two background slots and queue a third close.
        let pool = Pool::start(3, TIMEOUT);
        let (send, receive) = mpsc::channel();
        let mut gates = Vec::new();

        for i in 0..3 {
            let (release, wait) = mpsc::channel();
            gates.push(release);
            pool.opened();
            pool.close(Close(i, send.clone(), wait));
        }

        // Both reclaimers are gated. The third close must wait even
        // though another worker can run a directory operation.
        let mut running = [
            receive.recv_timeout(TIMEOUT).unwrap(),
            receive.recv_timeout(TIMEOUT).unwrap(),
        ];
        running.sort_unstable();
        assert_eq!(running, [0, 1]);
        pool.submit_ordered(move |_| send.send(3).unwrap()).unwrap();
        assert_eq!(receive.recv_timeout(TIMEOUT).unwrap(), 3);

        // Release one close. Its successor can now use the returned slot.
        gates[0].send(()).unwrap();
        assert_eq!(receive.recv_timeout(TIMEOUT).unwrap(), 2);
        for gate in &gates[1..] {
            gate.send(()).unwrap();
        }
        pool.shutdown();
    }

    /// Under continuous demand each queue gets a turn. Once the close
    /// limit is reached only foreground jobs can start.
    #[test]
    fn test_ready_queues_alternate() {
        // Keep both queues ready until the two close slots are occupied.
        let mut state = State::default();
        for _ in 0..3 {
            state.jobs.push_back(Box::new(|| {}));
            state.closes.push_back(Box::new(|| {}));
        }

        for expected in [false, true, false, true, false] {
            let (_, close) = state.next(2).unwrap();
            assert_eq!(close, expected);
        }

        // The last close waits for a slot even though no other job is ready.
        assert!(state.next(2).is_none());
        state.closing -= 1;
        assert!(state.next(2).unwrap().1);
    }

    /// Seal admission while the first job holds its turn. The second
    /// and its final close must still run before shutdown returns.
    #[test]
    fn test_shutdown_drains_pending_turn_and_close() {
        let pool = Pool::start(1, TIMEOUT);
        let (send, receive) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let (done, result) = mpsc::channel();

        // The first job keeps the second one out of the runnable queue.
        pool.submit_ordered(move |_turn| {
            send.send(()).unwrap();
            wait.recv_timeout(TIMEOUT).unwrap();
        })
        .unwrap();
        receive.recv_timeout(TIMEOUT).unwrap();

        // The second job hands its sender to the close queue. The channel
        // disconnects only when the last close completes.
        let closing = pool.clone();
        pool.submit_ordered(move |_turn| {
            closing.opened();
            done.send(()).unwrap();
            closing.close(done);
        })
        .unwrap();

        // Observe the shutdown gate before attempting more submissions.
        let stopping = pool.clone();
        let join = thread::spawn(move || stopping.shutdown());
        let deadline = Instant::now() + TIMEOUT;
        while !pool.0.state.lock().closed {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }

        assert!(matches!(pool.submit(|| {}), Err(Error::Closed)));
        assert!(matches!(pool.submit_ordered(|_| {}), Err(Error::Closed)));
        assert_eq!(result.try_recv(), Err(mpsc::TryRecvError::Empty));
        assert!(!join.is_finished());

        // Once released, both the queued job and its close must drain.
        release.send(()).unwrap();
        join.join().unwrap();
        result.try_recv().expect("the second job ran");
        assert_eq!(result.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        assert_eq!(pool.0.state.lock().threads, 0);
    }
}
