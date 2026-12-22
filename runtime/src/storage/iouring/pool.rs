//! A thread pool for one storage instance's synchronous filesystem calls.
//!
//! Opens, scans, and removals take turns within each partition. Releasing
//! a [`Turn`] moves that partition's next directory job to the ready queue,
//! even if its caller never polls again. A removal batch reserves all
//! its partitions together. It can run once it owns every turn and its
//! dependency has succeeded. Reopen flushes and direct descriptor opens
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

use super::{Hold, Unlinked, open::Files};
use crate::{
    Error,
    iouring::slab::{Id, Slab},
};
use commonware_utils::{
    bitmap::BitMap,
    channel::oneshot,
    sync::{Condvar, Mutex, MutexGuard},
};
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    fs::File,
    io, mem,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Maximum number of workers taking closes from the background queue.
const CLOSE_LIMIT: usize = 2;

/// A long batch keeps one file for descriptor pressure and opens the
/// next one. Share the remaining slots across all batch close jobs.
const BATCH_CLOSE_LIMIT: usize = Unlinked::LIMIT - 2;

/// A synchronous filesystem operation submitted to the pool.
type Job = Box<dyn FnOnce() + Send>;

/// Work selected for a storage worker. Only background closes count
/// against the close limit.
enum Work {
    Job(Job),
    Close(Close),
}

/// A batch returns its descriptor credit only after the files and their
/// directory hold have dropped. Ordinary blob closes have no credit.
struct Close {
    files: Files,
    credit: Option<BatchCredit>,
}

/// One file handed off by a batch and still counted against its limit.
struct BatchCredit(Arc<AtomicUsize>);

impl Drop for BatchCredit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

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

/// A file or set of descriptors to close on the current worker. Field order
/// ensures the descriptors close before the guard wakes waiting openers.
/// A worker short of descriptors may wait for this close while holding the
/// directory turn, so drop it before waiting for a turn or another job.
#[must_use]
pub(super) struct Reclaim<T> {
    _files: T,
    _guard: ReclaimGuard,
}

impl<T> Reclaim<T> {
    fn new(files: T, queue: &Arc<Queue>, state: &mut State) -> Self {
        state.reclaiming += 1;
        Self {
            _files: files,
            _guard: ReclaimGuard(queue.clone()),
        }
    }
}

/// Counts a foreground close until its descriptors have been released.
struct ReclaimGuard(Arc<Queue>);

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
    /// Deferred closes. Background workers take the oldest, helpers the newest eligible file.
    closes: VecDeque<Close>,
    /// Background closes counting against [`Queue::close_limit`].
    closing: usize,
    /// Foreground closes tracked by [`ReclaimGuard`], outside the background limit.
    reclaiming: usize,
    /// Whether to take a close next when both queues have runnable work.
    prefer_close: bool,
    /// Each entry has one owner (a job or a batch reservation).
    /// Its successors wait here without occupying a worker.
    waiting: HashMap<String, VecDeque<Waiter>>,
    /// Removal batches still waiting for at least one partition.
    batches: Slab<RemovalBatch>,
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

    /// Alternate between ready jobs and closes while background slots are free.
    fn next(&mut self, close_limit: usize) -> Option<Work> {
        if self.closing < close_limit
            && (self.prefer_close || self.jobs.is_empty())
            && let Some(close) = self.closes.pop_front()
        {
            self.closing += 1;
            self.prefer_close = false;
            return Some(Work::Close(close));
        }

        // Give a queued close the next opportunity after each foreground job.
        let job = self.jobs.pop_front()?;
        self.prefer_close = true;
        Some(Work::Job(job))
    }

    /// Let every idle worker recheck the shutdown condition.
    fn wake_all(&mut self) {
        for worker in self.idle.drain(..) {
            worker.unpark();
        }
    }
}

/// One position behind the current owner of a partition.
enum Waiter {
    /// An open, scan, or removal that needs only this turn.
    Single(Job),
    /// Every busy partition in a removal batch queues the same id.
    RemovalBatch(Id),
}

/// A removal batch waiting for partition turns. The last grant
/// removes this entry, even if the dependency has yet to finish.
#[derive(Default)]
struct RemovalBatch {
    /// Partitions whose predecessors have yet to release their turns.
    remaining: usize,
    /// Installed once the dependency has succeeded.
    job: Option<Job>,
}

/// A removal batch's positions in its partition queues. A failed or
/// abandoned dependency removes pending positions and releases held turns.
pub(super) struct Reservation {
    /// The pool that granted these positions.
    queue: Arc<Queue>,
    /// Every reserved partition, once each, including turns not yet granted.
    partitions: Vec<String>,
    /// Identifies the queued positions until submission or cancellation.
    /// The generation prevents a late submission from using a recycled slot.
    pending: Option<Id>,
}

impl Reservation {
    /// Commit the batch to storage. If it already owns every turn, queue
    /// it now. Otherwise the last predecessor will queue it directly.
    pub(super) fn submit(mut self, work: impl FnOnce(Self) + Send + 'static) {
        let queue = self.queue.clone();

        // The job owns the reservation from here on. By the time it
        // drops, it will own every turn and have no positions to cancel.
        let pending = self.pending.take();
        let job: Job = Box::new(move || work(self));

        // The last grant and submission race under the same lock. Whichever
        // happens second queues the job exactly once.
        let mut state = queue.state.lock();
        if let Some(batch) = pending.and_then(|id| state.batches.get_mut(id)) {
            batch.job = Some(job);
        } else {
            Queue::push(state, job);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.queue.state.lock();

        // Only an unsubmitted reservation can still have queued positions.
        // A retired id means every turn has already been granted.
        let cancelled = self
            .pending
            .filter(|&id| state.batches.remove(id).is_some());

        let mut wake = false;
        for partition in self.partitions.drain(..) {
            // A cancelled batch can own some turns and still be queued
            // for others. Removing a queued position leaves its owner alone.
            if let Some(id) = cancelled {
                let waiting = state.waiting.get_mut(&partition).unwrap();
                if let Some(index) = waiting.iter().rposition(
                    |waiter| matches!(waiter, Waiter::RemovalBatch(other) if *other == id),
                ) {
                    waiting.remove(index);
                    continue;
                }
            }

            // We own this turn. A worker picking up the first ready job
            // wakes peers for any further jobs released by this batch.
            if let Some(job) = self.queue.release(&mut state, partition) {
                state.jobs.push_back(job);
                wake = true;
            }
        }

        if wake {
            Queue::wake_one(state);
        }
    }
}

/// A directory operation releases its turn on every exit, including a panic.
pub(super) struct Turn {
    queue: Arc<Queue>,
    /// Only this partition's next operation becomes eligible on drop.
    partition: String,
    /// The worker will remain busy after releasing this turn.
    wake: bool,
}

impl Turn {
    /// Borrow the reserved name for the filesystem operation.
    pub(super) fn partition(&self) -> &str {
        &self.partition
    }

    /// Release the directory turn before closing a file. If a successor is
    /// waiting, wake an idle worker so it can start during the close.
    pub(super) fn release(mut self) {
        self.wake = true;
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let partition = mem::take(&mut self.partition);
        let mut state = self.queue.state.lock();

        let Some(job) = self.queue.release(&mut state, partition) else {
            return;
        };

        if self.wake {
            Queue::push(state, job);
        } else {
            // Returning directly to the work loop. Take the next job
            // there instead of waking a second worker to race this one.
            state.jobs.push_back(job);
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
    pub(super) async fn submit_and_wait<T: Send + 'static>(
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

    /// Queue `f` behind earlier opens, scans, and removals in this partition.
    /// As with [Self::submit], success means the pool accepted the job.
    ///
    /// Waiting jobs occupy no workers. When `f` starts, it owns the directory
    /// [Turn]. It can release the turn early to let the next job start while
    /// it closes a file.
    pub(super) fn submit_ordered(
        &self,
        partition: &str,
        f: impl FnOnce(Turn) + Send + 'static,
    ) -> Result<(), Error> {
        let partition = partition.to_owned();
        let key = partition.clone();
        let queue = self.0.clone();
        let job: Job = Box::new(move || {
            f(Turn {
                queue,
                partition,
                wake: false,
            })
        });
        let mut state = self.0.state.lock();
        if state.closed {
            return Err(Error::Closed);
        }

        match state.waiting.entry(key) {
            Entry::Occupied(mut entry) => entry.get_mut().push_back(Waiter::Single(job)),
            Entry::Vacant(entry) => {
                entry.insert(VecDeque::new());
                Queue::push(state, job);
            }
        }
        Ok(())
    }

    /// Reserve a removal batch's partitions together so two batches
    /// cannot take opposite positions in the queues they share.
    ///
    /// A vacant queue grants its turn immediately. For each busy partition,
    /// count one grant still due and place its batch id behind the predecessor.
    pub(super) fn reserve_removals(
        &self,
        removals: &[(String, Vec<u8>)],
    ) -> Result<Reservation, Error> {
        // Deduplicate only the reservations. Unlinks still follow the caller's order.
        let mut names: Vec<_> = removals.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        names.dedup();

        let partitions: Vec<_> = names.into_iter().map(str::to_owned).collect();

        let mut state = self.0.state.lock();
        if state.closed {
            return Err(Error::Closed);
        }

        // An uncontended batch needs no entry in the slab.
        let State {
            waiting, batches, ..
        } = &mut *state;

        let mut pending = None;
        for partition in &partitions {
            match waiting.entry(partition.clone()) {
                Entry::Vacant(entry) => {
                    entry.insert(VecDeque::new());
                }
                Entry::Occupied(mut entry) => {
                    let id =
                        *pending.get_or_insert_with(|| batches.insert(RemovalBatch::default()));
                    batches.get_mut(id).unwrap().remaining += 1;
                    entry.get_mut().push_back(Waiter::RemovalBatch(id));
                }
            }
        }

        Ok(Reservation {
            queue: self.0.clone(),
            partitions,
            pending,
        })
    }

    /// Register an open and keep the resident worker alive for its final close.
    /// If the background workers cannot take all queued closes, return one
    /// for the opener to drop after releasing its directory turn.
    #[must_use = "drop the returned files after releasing the directory turn"]
    pub(super) fn opened(&self) -> Option<Reclaim<Files>> {
        let mut state = self.0.state.lock();
        state.files += 1;

        if state.closes.len() <= self.0.close_limit - state.closing {
            return None;
        }

        // Leave batch files to the background workers unless a descriptor
        // allocation actually fails.
        let index = state
            .closes
            .iter()
            .rposition(|close| close.credit.is_none())?;
        let files = state.closes.remove(index)?.files;
        Some(Reclaim::new(files, &self.0, &mut state))
    }

    /// Track the files retained by a removal until this worker closes them.
    /// Register them after the last directory open and before releasing the turns.
    pub(super) fn track_close(&self, files: Unlinked) -> Option<Reclaim<Unlinked>> {
        (!files.is_empty()).then(|| Reclaim::new(files, &self.0, &mut self.0.state.lock()))
    }

    /// Close one queued file on this worker. If the queue is empty, wait
    /// for a running close to finish, if any. Return the number of queued
    /// and running closes observed before doing either.
    ///
    /// A worker holding a [`Reclaim`] could wait for its own close here.
    #[cold]
    pub(super) fn close_one(&self) -> usize {
        let mut state = self.0.state.lock();
        let running = state.closing + state.reclaiming;
        let outstanding = state.closes.len() + running;

        if let Some(files) = state.closes.pop_back() {
            // Even the only worker can reclaim a queued descriptor.
            let close = Reclaim::new(files, &self.0, &mut state);
            drop(state);
            drop(close);
        } else if running != 0 {
            // Only a completed close notifies this condition variable, and
            // parking_lot has no spurious wakes. The running count need not
            // fall since a worker can start another close before we resume.
            self.0.reclaimed.wait(&mut state);
        }

        outstanding
    }

    /// Retire a registered open and queue its descriptors for closing. The
    /// last reference can drop on any thread, even after shutdown.
    pub(super) fn close(&self, files: Files) {
        let mut state = self.0.state.lock();
        state.files -= 1;
        self.0.push_close(
            state,
            Close {
                files,
                credit: None,
            },
        );
    }

    /// Overlap reclamation with later unlinks in an admitted batch. The
    /// file never counted as an open blob. Its close can arrive after
    /// admission stops, while shutdown is still draining the batch.
    pub(super) fn try_close_unlinked(
        &self,
        file: File,
        hold: &Arc<Hold>,
        outstanding: &Arc<AtomicUsize>,
    ) -> Result<(), File> {
        let state = self.0.state.lock();

        // Never wait for another worker. The batch may hold the only one.
        if state.closes.len() + state.closing + state.reclaiming >= BATCH_CLOSE_LIMIT {
            return Err(file);
        }

        let outstanding = outstanding.clone();
        outstanding.fetch_add(1, Ordering::Relaxed);
        self.0.push_close(
            state,
            Close {
                files: Files::new(file, hold.clone()),
                credit: Some(BatchCredit(outstanding)),
            },
        );
        Ok(())
    }

    /// Refuse new jobs and wait for accepted jobs and queued closes to finish.
    /// Blobs still in use keep one worker for their eventual closes without
    /// delaying the runner's return.
    pub(super) fn shutdown(&self) {
        let mut state = self.0.state.lock();
        state.closed = true;
        state.wake_all();

        // A submitter racing shutdown may still hold a partition turn
        // before handing its batch to the scheduler or the storage pool.
        // Only the resident stays if a file can still enqueue a close.
        while state.busy != 0
            || !state.jobs.is_empty()
            || !state.closes.is_empty()
            || !state.waiting.is_empty()
            || state.threads > usize::from(state.files != 0)
        {
            self.0.drained.wait(&mut state);
        }

        assert!(state.waiting.is_empty());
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
    /// Pass a partition to its successor. Return the successor's job if
    /// this was its last missing turn and its dependency has succeeded.
    fn release(&self, state: &mut State, partition: String) -> Option<Job> {
        let Entry::Occupied(mut entry) = state.waiting.entry(partition) else {
            unreachable!("a directory turn must have a partition queue");
        };

        match entry.get_mut().pop_front() {
            Some(Waiter::Single(job)) => Some(job),
            Some(Waiter::RemovalBatch(id)) => {
                let batch = state.batches.get_mut(id).unwrap();
                batch.remaining -= 1;
                if batch.remaining != 0 {
                    return None;
                }

                // If the dependency is still pending, submit will observe
                // the retired id and queue the job itself.
                state.batches.remove(id).unwrap().job
            }
            None => {
                entry.remove();

                // A submitter racing shutdown may release the final turn
                // outside a storage worker after the pool has sealed.
                if state.closed && state.waiting.is_empty() {
                    state.wake_all();
                    self.drained.notify_all();
                }

                None
            }
        }
    }

    /// Queue a runnable foreground job and wake an idle worker if available.
    fn push(mut state: MutexGuard<'_, State>, job: Job) {
        state.jobs.push_back(job);
        Self::wake_one(state);
    }

    /// A burst of closes needs a single initial pickup.
    fn push_close(&self, mut state: MutexGuard<'_, State>, close: Close) {
        state.closes.push_back(close);
        if state.closing < self.close_limit && state.closes.len() == 1 {
            Self::wake_one(state);
        }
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
            let work = loop {
                if let Some(work) = state.next(self.close_limit) {
                    break work;
                }

                // Keep the last available worker while peers are busy.
                // Once sealed, only escaped handles can submit more closes.
                let retire = if state.closed {
                    !resident || (state.files == 0 && state.busy == 0 && state.waiting.is_empty())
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
            let closing = matches!(work, Work::Close(_));
            if let Err(panic) = catch_unwind(AssertUnwindSafe(|| match work {
                Work::Job(job) => job(),
                Work::Close(files) => drop(files),
            })) {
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
    use crate::storage::iouring::{
        retry_on_fd_exhaustion,
        tests::{create_test_directory, create_test_storage},
    };
    use commonware_formatting::hex;
    use std::{
        fs,
        sync::{Weak, mpsc},
    };

    const TIMEOUT: Duration = Duration::from_secs(10);

    impl Pool {
        /// A small pool for opens constructed directly by tests.
        pub(crate) fn new() -> Arc<Self> {
            Self::start(2, TIMEOUT)
        }

        /// Queue a file that pauses its worker before closing the descriptor.
        pub(crate) fn pause_close(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
            let (mut files, _) = test_files();
            let gate = files.pause_close();
            assert!(self.opened().is_none());
            self.close(files);
            gate
        }

        /// Whether a directory job currently owns this partition's turn.
        pub(crate) fn has_turn(&self, partition: &str) -> bool {
            self.0.state.lock().waiting.contains_key(partition)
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

        /// Wait for shutdown to stop accepting jobs before checking the drain.
        pub(crate) fn wait_for_shutdown(&self) {
            let deadline = Instant::now() + TIMEOUT;
            while !self.0.state.lock().closed {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
        }
    }

    /// Give each close a distinct directory hold so tests can observe its release.
    fn test_files() -> (Files, Weak<Hold>) {
        let directory = create_test_directory();
        let hold = Hold::acquire(&directory).unwrap();
        fs::remove_dir_all(directory).unwrap();

        let observer = Arc::downgrade(&hold);
        let files = Files::new(File::open("/dev/null").unwrap(), hold);
        (files, observer)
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
            let (files, hold) = test_files();
            assert!(pool.opened().is_none());
            pool.close(files);
            hold
        };
        let mut closed = (0..files).map(|_| queue()).collect::<Vec<_>>();

        let mut attempts = 0;
        let result: Result<(), Error> = retry_on_fd_exhaustion(&pool, || {
            attempts += 1;
            assert!(attempts <= expected);

            // A competitor takes each freed descriptor and immediately
            // queues its own close. The opener must still return.
            if attempts > 1
                && let Some(hold) = closed.pop()
            {
                assert!(hold.upgrade().is_none());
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
        let pool = Pool::start(2, TIMEOUT);

        // A removal keeps its own descriptor. A background worker picks
        // up the file and directory hold from the queue.
        let (started, release, hold) = if removal {
            let (entered, started) = mpsc::channel();
            let (release, wait) = mpsc::channel();

            // Exercise the same retained descriptor as a real removal.
            let (storage, root) = create_test_storage();
            fs::create_dir(root.join("p")).unwrap();
            fs::write(root.join("p").join(hex(b"a")), []).unwrap();

            let mut files = Unlinked::default();
            files
                .remove(storage.pool.as_ref(), &storage.pending, &root, "p", b"a")
                .unwrap();

            storage.shutdown();
            fs::remove_dir_all(root).unwrap();

            let worker = pool.clone();
            pool.submit(move || {
                let close = worker.track_close(files).unwrap();
                entered.send(()).unwrap();
                wait.recv_timeout(TIMEOUT).unwrap();
                drop(close);
            })
            .unwrap();

            (started, release, None)
        } else {
            let (mut files, hold) = test_files();
            let (started, release) = files.pause_close();
            assert!(pool.opened().is_none());
            pool.close(files);
            (started, release, Some(hold))
        };

        started.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(pool.0.state.lock().reclaiming, usize::from(removal));

        // Model the first failed allocation. The close can finish on
        // either side of the opener acquiring the pool lock.
        let mut attempts = 0;
        let result = retry_on_fd_exhaustion(&pool, || {
            attempts += 1;
            if attempts == 1 {
                release.send(()).unwrap();
                return Err(io::Error::from_raw_os_error(libc::EMFILE).into());
            }

            if let Some(hold) = &hold {
                assert!(hold.upgrade().is_none());
            }
            assert_eq!(pool.0.state.lock().reclaiming, 0);
            Ok(())
        });

        result.unwrap();
        assert_eq!(attempts, 2);
        pool.shutdown();
    }

    /// A successful open takes only the excess close and keeps it visible
    /// to workers short of descriptors until the file actually closes.
    #[test]
    fn test_opened_tracks_close_until_file_drops() {
        let pool = Pool::start(1, TIMEOUT);
        let resume = futures::executor::block_on(pool.pause());

        // One queued file fits in the background slot. The second creates
        // a backlog, so the third open must pick up the newer file.
        let (first, older) = test_files();
        let (mut second, newer) = test_files();
        let (started, release) = second.pause_close();
        assert!(pool.opened().is_none());
        pool.close(first);
        assert!(pool.opened().is_none());
        pool.close(second);

        let close = pool.opened().unwrap();
        let worker = thread::spawn(move || drop(close));
        started.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(pool.0.state.lock().reclaiming, 1);
        assert!(newer.upgrade().is_some());

        // The foreground credit must be returned after the descriptors.
        release.send(()).unwrap();
        worker.join().unwrap();
        assert!(newer.upgrade().is_none());
        assert!(older.upgrade().is_some());
        assert_eq!(pool.0.state.lock().reclaiming, 0);

        pool.close(test_files().0);
        resume.send(()).unwrap();
        pool.shutdown();
        assert!(older.upgrade().is_none());
    }

    /// Retire each queue as its last turn ends. Even a panicking worker
    /// must promote its own successors without another submission.
    #[test]
    fn test_partition_handoff_and_retirement() {
        let pool = Pool::start(2, TIMEOUT);
        let (release, gate) = mpsc::channel();
        let (send, receive) = mpsc::channel();
        pool.submit_ordered("a", move |_turn| {
            gate.recv_timeout(TIMEOUT).unwrap();
            panic!("directory job");
        })
        .unwrap();
        for i in 1..=4 {
            let send = send.clone();
            pool.submit_ordered("a", move |_turn| send.send(i).unwrap())
                .unwrap();
        }

        // Only the independent partition can run on the second worker.
        pool.submit_ordered("b", move |turn| {
            drop(turn);
            send.send(0).unwrap();
        })
        .unwrap();
        assert_eq!(receive.recv_timeout(TIMEOUT).unwrap(), 0);
        assert!(pool.has_turn("a"));
        assert!(!pool.has_turn("b"));

        release.send(()).unwrap();
        for expected in 1..=4 {
            assert_eq!(receive.recv_timeout(TIMEOUT).unwrap(), expected);
        }
        pool.shutdown();
        assert!(pool.0.state.lock().waiting.is_empty());
    }

    /// A failed dependency must leave no queued position behind a busy partition.
    /// Keep a real successor queued throughout to check its position survives.
    #[test]
    fn test_batch_cancellation_removes_waiters() {
        let pool = Pool::start(1, TIMEOUT);
        let items = [("busy".to_owned(), vec![1]), ("free".to_owned(), vec![2])];
        let owner = pool.reserve_removals(&items[..1]).unwrap();

        let (send, receive) = mpsc::channel();
        pool.submit_ordered("busy", move |_| send.send(()).unwrap())
            .unwrap();

        // Repeated cancellations must not grow the queue behind the owner.
        for _ in 0..32 {
            drop(pool.reserve_removals(&items).unwrap());
            assert!(!pool.has_turn("free"));
        }

        assert_eq!(pool.0.state.lock().waiting["busy"].len(), 1);

        drop(owner);
        receive.recv_timeout(TIMEOUT).unwrap();
        pool.shutdown();
    }

    /// The last grant can arrive while a dependency is still pending.
    /// Reusing the slot for another batch must not redirect the first job.
    #[test]
    fn test_batch_grant_before_dependency() {
        let pool = Pool::start(1, TIMEOUT);
        let items = [("a".to_owned(), vec![1]), ("b".to_owned(), vec![2])];
        let a = pool.reserve_removals(&items[..1]).unwrap();
        let first = pool.reserve_removals(&items[..1]).unwrap();
        drop(a);

        // Only the second batch is still waiting on a partition.
        let b = pool.reserve_removals(&items[1..]).unwrap();
        let second = pool.reserve_removals(&items[1..]).unwrap();

        // Submit out of order. Only the first batch may run before b is released.
        let (send, receive) = mpsc::channel();
        let next = send.clone();
        second.submit(move |_| next.send(2).unwrap());
        first.submit(move |_| send.send(1).unwrap());
        assert_eq!(receive.recv_timeout(TIMEOUT).unwrap(), 1);

        drop(b);
        assert_eq!(receive.recv_timeout(TIMEOUT).unwrap(), 2);
        pool.shutdown();
    }

    /// An external caller can reserve a batch just before admission
    /// closes. Releasing those turns must restart a queued successor even
    /// when every file worker was idle when shutdown began.
    #[test]
    fn test_shutdown_while_reserving_batch() {
        let pool = Pool::start(2, TIMEOUT);
        let items = [("a".to_owned(), vec![1]), ("b".to_owned(), vec![2])];
        let reservation = pool.reserve_removals(&items).unwrap();

        // Queue a successor while the caller still owns both turns.
        let (send, receive) = mpsc::channel();
        pool.submit_ordered("a", move |_| send.send(()).unwrap())
            .unwrap();

        let stopping = pool.clone();
        let stopped = thread::spawn(move || stopping.shutdown());
        pool.wait_for_shutdown();

        // Model destruction of a refused waiter and its held turns.
        assert!(!stopped.is_finished());
        drop(reservation);
        receive.recv_timeout(TIMEOUT).unwrap();
        stopped.join().unwrap();
        assert_eq!(pool.0.state.lock().threads, 0);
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
        // Fill the two background slots and queue a third close.
        let pool = Pool::start(3, TIMEOUT);
        let (first, release_first) = pool.pause_close();
        let (second, release_second) = pool.pause_close();
        let (third, release_third) = pool.pause_close();
        first.recv_timeout(TIMEOUT).unwrap();
        second.recv_timeout(TIMEOUT).unwrap();

        // Both reclaimers are gated. The third close must wait even
        // though another worker can run a directory operation.
        let (send, receive) = mpsc::channel();
        pool.submit_ordered("p", move |_| send.send(()).unwrap())
            .unwrap();
        receive.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(third.try_recv(), Err(mpsc::TryRecvError::Empty));

        // Release one close. Its successor can now use the returned slot.
        release_first.send(()).unwrap();
        third.recv_timeout(TIMEOUT).unwrap();
        release_second.send(()).unwrap();
        release_third.send(()).unwrap();
        pool.shutdown();
    }

    /// Running closes count against the handoff limit. A foreground
    /// open takes a batch close only after a descriptor allocation fails.
    #[test]
    fn test_batch_close_budget() {
        // Keep the only background close slot busy. Queue a handle behind
        // it, then fill the remaining slots with files from a batch.
        let pool = Pool::start(2, TIMEOUT);
        let (started, release) = pool.pause_close();
        started.recv_timeout(TIMEOUT).unwrap();
        let (handle, closed) = test_files();
        assert!(pool.opened().is_none());
        pool.close(handle);

        let directory = create_test_directory();
        let hold = Hold::acquire(&directory).unwrap();
        let outstanding = Arc::new(AtomicUsize::new(0));
        let offer =
            || pool.try_close_unlinked(File::open("/dev/null").unwrap(), &hold, &outstanding);
        for _ in 2..BATCH_CLOSE_LIMIT {
            offer().unwrap();
        }

        // Overflow stays with the batch. An open can retire the queued
        // handle, freeing a slot, but it must leave batch files alone.
        let retained = offer().unwrap_err();
        drop(pool.opened().unwrap());
        assert!(closed.upgrade().is_none());
        pool.try_close_unlinked(retained, &hold, &outstanding)
            .unwrap();
        assert!(pool.opened().is_none());

        // Descriptor exhaustion can reclaim a batch file. The retry must
        // observe its credit returned before it opens another descriptor.
        let full = BATCH_CLOSE_LIMIT - 1;
        assert_eq!(outstanding.load(Ordering::Relaxed), full);
        let mut first = true;
        retry_on_fd_exhaustion(&pool, || {
            if mem::take(&mut first) {
                return Err(io::Error::from_raw_os_error(libc::EMFILE).into());
            }
            assert_eq!(outstanding.load(Ordering::Relaxed), full - 1);
            Ok(())
        })
        .unwrap();

        // Pause the newest file while a foreground worker closes it.
        // Its slot stays occupied even after it leaves the queue.
        offer().unwrap();
        let (entered, finish) = pool
            .0
            .state
            .lock()
            .closes
            .back_mut()
            .unwrap()
            .files
            .pause_close();
        let worker = pool.clone();
        let closing = thread::spawn(move || worker.close_one());
        entered.recv_timeout(TIMEOUT).unwrap();
        let rejected = offer();
        finish.send(()).unwrap();
        closing.join().unwrap();
        assert!(rejected.is_err());
        offer().unwrap();

        // Retire the two opens and drain the batch.
        pool.close(test_files().0);
        pool.close(test_files().0);
        release.send(()).unwrap();
        pool.shutdown();
        assert_eq!(outstanding.load(Ordering::Relaxed), 0);
        drop(hold);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Under continuous demand each queue gets a turn. Once the close
    /// limit is reached only foreground jobs can start.
    #[test]
    fn test_ready_queues_alternate() {
        // Keep both queues ready until the two close slots are occupied.
        let mut state = State::default();
        for _ in 0..3 {
            state.jobs.push_back(Box::new(|| {}));
            state.closes.push_back(Close {
                files: test_files().0,
                credit: None,
            });
        }

        for expected in [false, true, false, true, false] {
            let work = state.next(2).unwrap();
            assert_eq!(matches!(work, Work::Close(_)), expected);
        }

        // The last close waits for a slot even though no other job is ready.
        assert!(state.next(2).is_none());
        state.closing -= 1;
        assert!(matches!(state.next(2), Some(Work::Close(_))));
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
        pool.submit_ordered("p", move |_turn| {
            send.send(()).unwrap();
            wait.recv_timeout(TIMEOUT).unwrap();
        })
        .unwrap();
        receive.recv_timeout(TIMEOUT).unwrap();

        // The second job hands its file to the close queue. Only the
        // final close releases the file's directory hold.
        let (files, hold) = test_files();
        let closing = pool.clone();
        pool.submit_ordered("p", move |_turn| {
            assert!(closing.opened().is_none());
            done.send(()).unwrap();
            closing.close(files);
        })
        .unwrap();

        // Observe the shutdown gate before attempting more submissions.
        let stopping = pool.clone();
        let join = thread::spawn(move || stopping.shutdown());
        pool.wait_for_shutdown();

        assert!(matches!(pool.submit(|| {}), Err(Error::Closed)));
        assert!(matches!(
            pool.submit_ordered("p", |_| {}),
            Err(Error::Closed)
        ));
        assert_eq!(result.try_recv(), Err(mpsc::TryRecvError::Empty));
        assert!(!join.is_finished());

        // Once released, both the queued job and its close must drain.
        release.send(()).unwrap();
        join.join().unwrap();
        result.try_recv().expect("the second job ran");
        assert!(hold.upgrade().is_none());
        assert_eq!(pool.0.state.lock().threads, 0);
    }
}
