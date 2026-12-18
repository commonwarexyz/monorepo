//! Run synchronous filesystem calls for one storage instance.
//!
//! Only the first directory operation is runnable. Finishing its turn
//! promotes the next one, even if its caller has stopped polling. Other
//! work, including predecessor flushes and closes, needs no turn.
//!
//! Threads own only the queue. Dropping the last pool handle can happen
//! on a ring worker, so it signals the threads without joining them.

use crate::Error;
use commonware_utils::{
    channel::oneshot,
    sync::{Condvar, Mutex, MutexGuard},
};
use std::{
    collections::VecDeque,
    io,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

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
    /// Idle lifetime of a worker beyond the first.
    keep_alive: Duration,
}

#[derive(Default)]
struct State {
    /// Ready jobs in submission order.
    jobs: VecDeque<Job>,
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
        Self::start(32, Duration::from_secs(10))
    }

    /// Start one resident. A backlog may grow the pool up to `limit`.
    pub(super) fn start(limit: usize, keep_alive: Duration) -> Arc<Self> {
        let queue = Arc::new(Queue {
            state: Mutex::new(State {
                threads: 1,
                ..State::default()
            }),
            drained: Condvar::new(),
            limit,
            keep_alive,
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
        result(receive).await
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

/// Deliver a filesystem error or propagate a job's panic to its caller.
pub(super) async fn result<T>(
    receive: oneshot::Receiver<thread::Result<Result<T, Error>>>,
) -> Result<T, Error> {
    match receive.await.map_err(|_| Error::Closed)? {
        Ok(result) => result,
        Err(panic) => resume_unwind(panic),
    }
}

impl Queue {
    /// Arrange the first pickup. A caller awaiting a result can also
    /// wake a second idle worker behind a close, without starting one.
    /// The workers themselves arrange further pickups for a backlog.
    fn push(self: &Arc<Self>, mut state: MutexGuard<'_, State>, job: Job, observed: bool) {
        state.jobs.push_back(job);
        if state.jobs.len() == 1 || (observed && state.jobs.len() == 2 && !state.idle.is_empty()) {
            self.schedule(state);
        }
    }

    /// Reserve a slot before starting a thread outside the queue lock.
    /// A worker already waking or starting can take a job itself.
    fn schedule(self: &Arc<Self>, mut state: MutexGuard<'_, State>) {
        if let Some(worker) = state.idle.pop() {
            drop(state);
            worker.unpark();
        } else if state.busy == state.threads && state.threads < self.limit && !state.closed {
            state.threads += 1;
            drop(state);

            // Failure to grow leaves the job for an existing worker.
            if let Err(error) = self.spawn(false) {
                self.state.lock().threads -= 1;
                self.drained.notify_all();
                tracing::warn!(%error, "failed to grow storage pool");
            }
        }
    }

    /// Threads share no runtime state and never own a ring.
    fn spawn(self: &Arc<Self>, resident: bool) -> io::Result<()> {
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
            let job = loop {
                if let Some(job) = state.jobs.pop_front() {
                    break job;
                }

                // A running open can still publish a file. At shutdown the
                // resident waits until the last possible close has arrived.
                let finished = state.closed && state.files == 0 && state.busy == 0;
                if finished || (!resident && (state.closed || idle.elapsed() >= self.keep_alive)) {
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
                    thread::park_timeout(self.keep_alive.saturating_sub(idle.elapsed()));
                }

                state = self.state.lock();
                if let Some(i) = state.idle.iter().position(|t| t.id() == me.id()) {
                    state.idle.swap_remove(i);
                }
            };

            state.busy += 1;

            // Each thread starting or waking already covers one pickup.
            // Pass on enough work before entering a blocking syscall.
            let picking_up = state.threads - state.busy - state.idle.len();
            if state.jobs.len() <= picking_up {
                drop(state);
            } else {
                self.schedule(state);
            }

            // A result receiver can run arbitrary wake code. Never lose a
            // worker or its slot to an observer's panic.
            if let Err(panic) = catch_unwind(AssertUnwindSafe(job)) {
                std::mem::forget(panic);
            }

            state = self.state.lock();
            state.busy -= 1;
            if state.closed && state.busy == 0 && state.jobs.is_empty() {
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

    /// A single notification must suffice to grow the pool, even when
    /// every worker blocks immediately. Surplus threads then expire.
    #[test]
    fn test_growth_and_retirement() {
        let pool = Pool::start(3, Duration::from_millis(20));
        let (send, receive) = mpsc::channel();
        let mut gates = Vec::new();
        let mut state = pool.0.state.lock();
        for i in 0..4 {
            let send = send.clone();
            let (release, wait) = mpsc::channel();
            gates.push(release);
            state.jobs.push_back(Box::new(move || {
                send.send(i).unwrap();
                wait.recv_timeout(TIMEOUT).unwrap();
            }));
        }
        pool.0.schedule(state);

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
