//! Run synchronous filesystem calls for one storage instance.
//!
//! Only the first directory operation is runnable. Finishing its turn
//! promotes the next one, even if its caller has stopped polling. Other
//! work, including predecessor flushes and closes, needs no turn.
//!
//! Foreground jobs and deferred closes alternate when both are ready.
//! At most two workers take queued closes at a time. A foreground job
//! can also close files itself. When descriptors run out, it can reclaim
//! a queued file without waiting for another worker.
//!
//! Threads own only the queue. Dropping the last pool handle can happen
//! on a ring worker, so it signals the threads without joining them.

use crate::Error;
use commonware_utils::{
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

/// Bound filesystem concurrency independently of user blocking tasks.
const LIMIT: usize = 32;

/// Reclaim files in parallel without a burst of closes monopolizing the pool.
const CLOSE_LIMIT: usize = 2;

/// Retire surplus workers after a quiet period.
const KEEP_ALIVE: Duration = Duration::from_secs(10);

type Job = Box<dyn FnOnce() + Send>;

/// A handle shared by storage, its jobs and its open files.
pub(super) struct Pool(Arc<Queue>);

struct Queue {
    /// All scheduling decisions are made under this lock.
    state: Mutex<State>,
    /// Wake shutdown when the last job finishes.
    drained: Condvar,
    /// Maximum simultaneous filesystem calls.
    limit: usize,
    /// Maximum concurrent background closes. A foreground job can still
    /// run while every allowed close is busy.
    close_limit: usize,
    /// Idle lifetime of a worker beyond the first.
    keep_alive: Duration,
    #[cfg(test)]
    fail_growth: AtomicBool,
}

#[derive(Default)]
struct State {
    /// Ready caller-awaited jobs in submission order.
    jobs: VecDeque<Job>,
    /// Physical file reclamation can be slow even after a durable unlink.
    closes: VecDeque<Job>,
    /// Workers currently executing deferred closes.
    closing: usize,
    /// Alternate when both queues are ready so neither can starve.
    prefer_close: bool,
    /// While one directory job has the turn, its successors wait here.
    waiting: Option<VecDeque<Job>>,
    /// Live workers, including threads being started outside the lock.
    threads: usize,
    /// Workers executing a job outside the lock.
    busy: usize,
    /// Refuse new calls, but still accept closes from escaped blobs.
    closed: bool,
    /// Wake the most recently parked worker so idle peers can expire.
    idle: Vec<thread::Thread>,
    /// Each open can still submit one close, even after shutdown.
    files: usize,
}

impl State {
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
    /// Arrange another pickup before this worker enters a slow close.
    pub(super) fn release(mut self) {
        self.wake = true;
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut state = self.queue.state.lock();
        if let Some(job) = state.waiting.as_mut().unwrap().pop_front() {
            if self.wake {
                self.queue.push(state, job, true);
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
    /// Keep one worker available even when the first job is a final close.
    pub(super) fn new() -> Arc<Self> {
        Self::start(LIMIT, KEEP_ALIVE)
    }

    /// Start one resident. A backlog may grow the pool up to `limit`.
    pub(super) fn start(limit: usize, keep_alive: Duration) -> Arc<Self> {
        assert!(limit > 0);
        let queue = Arc::new(Queue {
            state: Mutex::new(State {
                threads: 1,
                ..State::default()
            }),
            drained: Condvar::new(),
            limit,
            close_limit: limit.saturating_sub(1).clamp(1, CLOSE_LIMIT),
            keep_alive,
            #[cfg(test)]
            fail_growth: AtomicBool::new(false),
        });
        queue.spawn(true).expect("failed to start storage worker");
        Arc::new(Self(queue))
    }

    /// Transfer ownership before waiting for the result. Abandoning the
    /// receiver never interrupts a syscall sequence.
    pub(super) async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let (send, receive) = oneshot::channel();
        self.submit(move || {
            let _ = send.send(catch_unwind(AssertUnwindSafe(f)));
        })?;
        match super::storage_wait(receive)
            .await
            .map_err(|_| Error::Closed)?
        {
            Ok(result) => result,
            Err(panic) => resume_unwind(panic),
        }
    }

    /// Submit work that has no directory ordering dependency.
    pub(super) fn submit(&self, job: impl FnOnce() + Send + 'static) -> Result<(), Error> {
        let state = self.0.state.lock();
        if state.closed {
            return Err(Error::Closed);
        }

        self.0.push(state, Box::new(job), true);
        Ok(())
    }

    /// Reserve a turn without occupying a worker while a predecessor runs.
    pub(super) fn directory(&self, f: impl FnOnce(Turn) + Send + 'static) -> Result<(), Error> {
        let queue = self.0.clone();
        let job: Job = Box::new(move || f(Turn { queue, wake: false }));
        let mut state = self.0.state.lock();
        if state.closed {
            return Err(Error::Closed);
        }

        if let Some(waiting) = &mut state.waiting {
            waiting.push_back(job);
        } else {
            state.waiting = Some(VecDeque::new());
            self.0.push(state, job, true);
        }
        Ok(())
    }

    /// Keep a stream of opens and drops from outrunning the closers.
    /// Leave files to the background workers while they have capacity.
    pub(super) fn before_open(&self) {
        let mut state = self.0.state.lock();
        if state.closes.len() <= self.0.close_limit - state.closing {
            return;
        }

        let close = state.closes.pop_back().unwrap();
        drop(state);
        close();
    }

    /// Give a failed descriptor acquisition one more chance after
    /// reclaiming a queued file. Never wait for a closer, retry a mutation
    /// or repeat a failed sync.
    pub(super) fn retry_open<T>(
        &self,
        mut open: impl FnMut() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let result = open();
        if let Err(Error::Io(error) | Error::BlobOpenFailed(_, _, error)) = &result
            && matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
        {
            let close = self.0.state.lock().closes.pop_back();
            if let Some(close) = close {
                close();
                return open();
            }
        }
        result
    }

    /// A blob can outlive the runner. Keep one worker for its eventual
    /// close without making shutdown wait for the handle itself.
    pub(super) fn opened(&self) {
        self.0.state.lock().files += 1;
    }

    /// Replace the open with its close job in the same critical section.
    pub(super) fn close(&self, files: impl Send + 'static) {
        let mut state = self.0.state.lock();
        state.files -= 1;
        self.0.push(state, Box::new(move || drop(files)), false);
    }

    /// Called after the rings retire their final requests. A queued directory
    /// operation always has a runnable or executing predecessor.
    pub(super) fn shutdown(&self) {
        let mut state = self.0.state.lock();
        state.closed = true;
        state.wake_all();
        while state.busy != 0
            || !state.jobs.is_empty()
            || !state.closes.is_empty()
            || state.threads > usize::from(state.files != 0)
        {
            self.0.drained.wait(&mut state);
        }
        debug_assert!(state.waiting.is_none());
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
    /// A burst of closes needs a single initial pickup. A foreground job
    /// can wake another worker even if earlier closes are still waiting.
    fn push(&self, mut state: MutexGuard<'_, State>, job: Job, observed: bool) {
        if observed {
            state.jobs.push_back(job);
        } else {
            state.closes.push_back(job);
        }
        if (observed || (state.closing < self.close_limit && state.closes.len() == 1))
            && let Some(worker) = state.idle.pop()
        {
            drop(state);
            worker.unpark();
        }
    }

    /// Before entering a blocking call, pass on any backlog and keep one
    /// worker available for arrivals. Only filesystem workers grow the pool.
    fn schedule(self: &Arc<Self>, mut state: MutexGuard<'_, State>) {
        let picking_up = state.threads - state.busy - state.idle.len();
        if state.ready(self.close_limit) > picking_up
            && let Some(worker) = state.idle.pop()
        {
            drop(state);
            worker.unpark();
        } else if state.busy == state.threads && state.threads < self.limit && !state.closed {
            state.threads += 1;
            drop(state);

            // Failure to grow leaves the job for an existing worker.
            if let Err(error) = self.spawn(false) {
                let mut state = self.state.lock();
                state.threads -= 1;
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

    /// Threads share no runtime state and never own a ring.
    fn spawn(self: &Arc<Self>, resident: bool) -> io::Result<()> {
        #[cfg(test)]
        if !resident && self.fail_growth.swap(false, Ordering::Relaxed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }

        let queue = self.clone();
        thread::Builder::new()
            .name("iou-fs".into())
            .spawn(move || queue.run(resident))?;
        Ok(())
    }

    fn run(self: Arc<Self>, resident: bool) {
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
                    state.threads -= 1;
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
            }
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
        /// Whether a directory job currently owns the turn.
        pub(crate) fn has_turn(&self) -> bool {
            self.0.state.lock().waiting.is_some()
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

    /// Reclaim only on descriptor exhaustion. The retry can reenter
    /// the queue and cannot loop even if another caller takes the slot.
    #[test]
    fn test_descriptor_pressure_retries_only_the_open() {
        let pool = Pool::start(1, TIMEOUT);
        let release = futures::executor::block_on(pool.pause());

        for code in [libc::EIO, libc::EMFILE, libc::ENFILE] {
            let (send, closed) = mpsc::channel::<()>();
            pool.opened();
            pool.close(send);

            let mut attempts = 0;
            let result: Result<(), Error> = pool.retry_open(|| {
                attempts += 1;
                if attempts == 2 {
                    assert_eq!(closed.try_recv(), Err(mpsc::TryRecvError::Disconnected));
                }
                Err(io::Error::from_raw_os_error(code).into())
            });
            assert!(matches!(result, Err(Error::Io(error)) if error.raw_os_error() == Some(code)));
            assert_eq!(attempts, if code == libc::EIO { 1 } else { 2 });
        }

        release.send(()).unwrap();
        pool.shutdown();
    }

    /// A failed start must return its slot. The resident can pick up
    /// queued work and retry growth before the next job blocks.
    #[test]
    fn test_failed_growth_preserves_queued_work() {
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
        let pool = Pool::start(3, Duration::from_millis(20));
        let (send, receive) = mpsc::channel();
        let mut gates = Vec::new();
        for i in 0..4 {
            let send = send.clone();
            let (release, wait) = mpsc::channel();
            gates.push(release);
            pool.submit(move || {
                send.send(i).unwrap();
                wait.recv_timeout(TIMEOUT).unwrap();
            })
            .unwrap();
        }

        let mut started: Vec<_> = (0..3)
            .map(|_| receive.recv_timeout(TIMEOUT).unwrap())
            .collect();
        started.sort_unstable();
        assert_eq!(started, [0, 1, 2]);
        assert_eq!(pool.0.state.lock().threads, 3);

        // The fourth job needs no new submission to start.
        gates.remove(0).send(()).unwrap();
        assert_eq!(receive.recv_timeout(TIMEOUT).unwrap(), 3);
        for gate in gates {
            gate.send(()).unwrap();
        }

        let mut state = pool.0.state.lock();
        let deadline = Instant::now() + TIMEOUT;
        while state.threads > 1 {
            assert!(!pool.0.drained.wait_until(&mut state, deadline).timed_out());
        }
        assert_eq!(state.threads, 1);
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
        pool.directory(move |_| send.send(3).unwrap()).unwrap();
        assert_eq!(receive.recv_timeout(TIMEOUT).unwrap(), 3);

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
        let mut state = State::default();
        for _ in 0..3 {
            state.jobs.push_back(Box::new(|| {}));
            state.closes.push_back(Box::new(|| {}));
        }

        for expected in [false, true, false, true, false] {
            let (_, close) = state.next(2).unwrap();
            assert_eq!(close, expected);
        }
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
        pool.directory(move |_turn| {
            send.send(()).unwrap();
            wait.recv_timeout(TIMEOUT).unwrap();
        })
        .unwrap();
        receive.recv_timeout(TIMEOUT).unwrap();
        let closing = pool.clone();
        pool.directory(move |_turn| {
            closing.opened();
            done.send(()).unwrap();
            closing.close(done);
        })
        .unwrap();

        let stopping = pool.clone();
        let join = thread::spawn(move || stopping.shutdown());
        let deadline = Instant::now() + TIMEOUT;
        while !pool.0.state.lock().closed {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }

        assert!(matches!(pool.submit(|| {}), Err(Error::Closed)));
        assert!(matches!(pool.directory(|_| {}), Err(Error::Closed)));
        assert_eq!(result.try_recv(), Err(mpsc::TryRecvError::Empty));
        assert!(!join.is_finished());

        release.send(()).unwrap();
        join.join().unwrap();
        result.try_recv().expect("the second job ran");
        assert_eq!(result.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        assert_eq!(pool.0.state.lock().threads, 0);
    }
}
