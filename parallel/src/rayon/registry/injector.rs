//! The incoming job queues of a pool's worker groups.
//!
//! The injector holds one Local queue per group and one shared Wide queue. Within each queue,
//! incoming jobs are grouped by their caller source key and scheduled by start-time fair queueing
//! across active sources while keeping strict arrival order within each source:
//!
//! ```text
//!   source A (burst)   [A0, A1, A2, A3, ...] --+
//!                                              +--> min (start_tag, order) --> worker pop
//!   source B (probe)   [B0] -------------------+
//! ```
//!
//! A single active source sees one FIFO sub-queue. When a second source arrives behind a queued
//! burst that has already entered service, its initial start tag matches the queue's current
//! virtual round while the burst's next queued job sits one round ahead, so the new source runs on
//! the next worker pop. Across a group's Local queue and the Wide queue, jobs from the same source
//! follow their global arrival order, and distinct sources alternate turns. Each queue maintains
//! an atomic empty flag so the wake protocol can check for pending work without taking the lock.

use super::JobRef;
use crossbeam_utils::CachePadded;
use std::{
    collections::VecDeque,
    sync::{
        Mutex, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
};

/// Maximum idle per-source slots retained in one queue for allocation reuse and round memory.
const MAX_IDLE_SOURCES: usize = 64;

/// Queued jobs and virtual clock state for one source within a [`FairQueue`].
struct SourceQueue {
    source: u64,
    start_tag: u64,
    last_finish: u64,
    jobs: VecDeque<(u64, JobRef)>,
}

/// Start-time fair queue across caller source keys, with strict FIFO order per source.
#[derive(Default)]
struct FairQueue {
    sources: Vec<SourceQueue>,
    active: Vec<usize>,
    last_pushed: usize,
    vtime: u64,
}

impl FairQueue {
    const fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    /// Appends `job` under `source` at arrival `order` and returns whether the queue was empty.
    fn push(&mut self, order: u64, source: u64, job: JobRef) -> bool {
        let was_empty = self.active.is_empty();
        let slot = self.slot_for(source);
        self.last_pushed = slot;
        let entry = &mut self.sources[slot];
        if entry.jobs.is_empty() {
            entry.start_tag = self.vtime.max(entry.last_finish);
            self.active.push(slot);
        }
        entry.jobs.push_back((order, job));
        was_empty
    }

    /// Finds or allocates a slot for `source`, recycling the oldest idle slot past the cap.
    fn slot_for(&mut self, source: u64) -> usize {
        if self.last_pushed < self.sources.len() && self.sources[self.last_pushed].source == source
        {
            return self.last_pushed;
        }
        if let Some(slot) = self.sources.iter().position(|entry| entry.source == source) {
            return slot;
        }
        if self.sources.len() - self.active.len() >= MAX_IDLE_SOURCES
            && let Some((slot, entry)) = self
                .sources
                .iter_mut()
                .enumerate()
                .filter(|(_, entry)| entry.jobs.is_empty())
                .min_by_key(|(_, entry)| entry.last_finish)
        {
            entry.source = source;
            entry.start_tag = 0;
            entry.last_finish = 0;
            return slot;
        }
        self.sources.push(SourceQueue {
            source,
            start_tag: 0,
            last_finish: 0,
            jobs: VecDeque::new(),
        });
        self.sources.len() - 1
    }

    /// Index into `active` of the source due next, breaking start-tag ties by arrival order.
    fn next_active(&self) -> Option<usize> {
        match self.active.len() {
            0 => None,
            1 => Some(0),
            len => (0..len).min_by_key(|&pos| {
                let entry = &self.sources[self.active[pos]];
                let &(order, _) = entry
                    .jobs
                    .front()
                    .expect("active source queue must be non-empty");
                (entry.start_tag, order)
            }),
        }
    }

    /// Returns the `(source, order)` of the job this queue would pop next.
    fn peek(&self) -> Option<(u64, u64)> {
        let pos = self.next_active()?;
        let entry = &self.sources[self.active[pos]];
        let &(order, _) = entry.jobs.front()?;
        Some((entry.source, order))
    }

    /// Pops the next fair job and advances the queue's virtual clock.
    fn pop(&mut self) -> Option<JobRef> {
        let pos = self.next_active()?;
        let slot = self.active[pos];
        let entry = &mut self.sources[slot];
        let (_, job) = entry.jobs.pop_front()?;
        let start = entry.start_tag;
        self.vtime = self.vtime.max(start);
        let finish = start.saturating_add(1);
        entry.last_finish = finish;
        entry.start_tag = finish;
        if entry.jobs.is_empty() {
            self.active.swap_remove(pos);
        }
        Some(job)
    }
}

/// The jobs waiting in each queue, sharing one monotonic admission counter.
struct Queues {
    jobs: Box<[FairQueue]>,
    last_wide: Box<[Option<bool>]>,
    next: u64,
}

/// A registry's incoming queues: one Local queue per group, then the shared Wide queue.
pub(super) struct Injector {
    queues: Mutex<Queues>,

    /// Whether each queue is empty, indexed like the queues.
    empty: Box<[CachePadded<AtomicBool>]>,
}

impl Injector {
    /// Creates the Local queues of `groups` groups and the Wide queue after them.
    pub(super) fn new(groups: usize) -> Self {
        Self {
            queues: Mutex::new(Queues {
                jobs: (0..=groups).map(|_| FairQueue::default()).collect(),
                last_wide: (0..groups).map(|_| None).collect(),
                next: 0,
            }),
            empty: (0..=groups)
                .map(|_| CachePadded::new(AtomicBool::new(true)))
                .collect(),
        }
    }

    /// The index of the Wide queue.
    pub(super) const fn wide(&self) -> usize {
        self.empty.len() - 1
    }

    /// Queues `job` from `source` in `queue` and returns whether that queue was empty.
    pub(super) fn push(&self, queue: usize, source: u64, job: JobRef) -> bool {
        let mut queues = self.queues.lock().unwrap();

        // Assign the order and publish the job in the same critical section.
        // Exhaustion aborts before an arrival number can repeat.
        let order = queues.next;
        queues.next = order
            .checked_add(1)
            .unwrap_or_else(|| std::process::abort());
        let was_empty = queues.jobs[queue].push(order, source, job);
        if was_empty {
            self.empty[queue].store(false, Ordering::Release);
        }
        was_empty
    }

    /// Takes the next fair job across `group`'s Local queue and the Wide queue, or declines if
    /// another thread holds the lock. Jobs from the same source follow arrival order across both
    /// queues, and distinct sources alternate turns. Contending workers resume their work search
    /// without parking.
    pub(super) fn pop(&self, group: usize) -> Option<JobRef> {
        let wide = self.wide();
        if self.is_empty(group) && self.is_empty(wide) {
            return None;
        }

        let mut queues = match self.queues.try_lock() {
            Ok(queues) => queues,
            Err(TryLockError::WouldBlock) => return None,
            Err(TryLockError::Poisoned(error)) => panic!("{error}"),
        };
        let queue = match (queues.jobs[group].peek(), queues.jobs[wide].peek()) {
            (Some((local_src, local_ord)), Some((wide_src, wide_ord))) => {
                if local_src == wide_src {
                    if local_ord < wide_ord { group } else { wide }
                } else {
                    match queues.last_wide[group] {
                        Some(true) => group,
                        Some(false) => wide,
                        None if local_ord < wide_ord => group,
                        None => wide,
                    }
                }
            }
            (Some(_), None) => group,
            (None, Some(_)) => wide,
            (None, None) => return None,
        };
        let job = queues.jobs[queue]
            .pop()
            .expect("peeked queue must contain a job");
        if queues.jobs[queue].is_empty() {
            self.empty[queue].store(true, Ordering::Release);
        }
        queues.last_wide[group] = if queues.jobs[group].is_empty() && queues.jobs[wide].is_empty() {
            None
        } else {
            Some(queue == wide)
        };
        Some(job)
    }

    /// Whether `queue` is empty.
    pub(super) fn is_empty(&self, queue: usize) -> bool {
        self.empty[queue].load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use crate::rayon::{ThreadPoolBuilder, Yield, registry::Placement};
    use commonware_utils::NZUsize;
    use std::{
        sync::{Arc, mpsc},
        time::Duration,
    };

    /// A worker whose search finds the admission lock held by another thread reports an idle
    /// search instead of blocking, leaves the queued jobs in place, and runs them in arrival
    /// order once the lock is released.
    #[test]
    fn contended_admission_keeps_worker_available() {
        // One worker in one group, so every queued job waits for this worker's search.
        let pool = Arc::new(
            ThreadPoolBuilder::new(NZUsize!(1))
                .group_width(1)
                .build()
                .unwrap(),
        );
        let timeout = Duration::from_secs(10);

        // Hold the worker inside a job. On the first command it searches while the test thread
        // holds the admission lock, and on the second it returns to the worker loop.
        let (ready_tx, ready_rx) = mpsc::channel();
        let (phase_tx, phase_rx) = mpsc::channel();
        let (yielded_tx, yielded_rx) = mpsc::channel();
        let worker_pool = Arc::clone(&pool);
        pool.spawn(move || {
            ready_tx.send(()).unwrap();
            phase_rx.recv().unwrap();
            yielded_tx.send(worker_pool.yield_now()).unwrap();
            phase_rx.recv().unwrap();
        });
        ready_rx.recv_timeout(timeout).unwrap();

        // Queue one Local and one Wide job, in that order, that only the parked worker can run.
        let (job_tx, job_rx) = mpsc::channel();
        for (index, placement) in [Placement::Local(0), Placement::Wide { near: 0 }]
            .into_iter()
            .enumerate()
        {
            let job_tx = job_tx.clone();
            pool.spawn_in(placement, move || job_tx.send(index).unwrap());
        }

        // Hold the admission lock across the worker's search, record what the search reported and
        // whether the jobs stayed queued, then release the lock and the worker.
        let registry = pool.registry();
        let held = registry.injector.queues.lock().unwrap();
        phase_tx.send(()).unwrap();
        let yielded = yielded_rx.recv_timeout(timeout);
        let injector = &registry.injector;
        let jobs_remain = !injector.is_empty(0) && !injector.is_empty(injector.wide());
        drop(held);
        phase_tx.send(()).unwrap();
        let completed = [
            job_rx.recv_timeout(timeout).unwrap(),
            job_rx.recv_timeout(timeout).unwrap(),
        ];

        // The search declined without blocking, both jobs stayed queued, and the worker ran them
        // in arrival order afterward.
        assert_eq!(yielded.unwrap(), Some(Yield::Idle));
        assert!(jobs_remain);
        assert_eq!(completed, [0, 1]);
    }

    /// Once a bursty source has entered service, a newly arriving job from another source runs on
    /// the very next worker turn rather than behind the burst, while jobs within each source keep
    /// strict FIFO arrival order.
    #[test]
    fn active_burst_yields_next_turn_to_new_source_while_keeping_fifo() {
        let pool = ThreadPoolBuilder::new(NZUsize!(1))
            .group_width(1)
            .build()
            .unwrap();
        let timeout = Duration::from_secs(10);
        let wide = Placement::Wide { near: 0 };

        // Start the first job of source 1 and hold the worker inside it so subsequent jobs queue.
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        pool.spawn_sourced(wide, 1, move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        started_rx.recv_timeout(timeout).unwrap();

        // Queue 64 more Wide jobs from source 1, then 1 Wide job from source 2.
        let (done_tx, done_rx) = mpsc::channel();
        for seq in 1..=64usize {
            let done_tx = done_tx.clone();
            pool.spawn_sourced(wide, 1, move || done_tx.send((1u64, seq)).unwrap());
        }
        pool.spawn_sourced(wide, 2, move || done_tx.send((2u64, 0usize)).unwrap());

        // Release the worker and collect all 65 completions in execution order.
        release_tx.send(()).unwrap();
        let completed: Vec<_> = (0..65)
            .map(|_| done_rx.recv_timeout(timeout).unwrap())
            .collect();

        // Source 2 takes the immediate next turn, and source 1 drains in exact FIFO order.
        assert_eq!(completed[0], (2, 0));
        let expected_a: Vec<_> = (1..=64).map(|seq| (1, seq)).collect();
        assert_eq!(&completed[1..], expected_a.as_slice());
    }

    /// When workers are held before any job from a burst runs, active sources take round-robin
    /// turns across both Wide and Local placements without starving behind the burst.
    #[test]
    fn held_burst_round_robins_across_sources_and_placements() {
        let pool = ThreadPoolBuilder::new(NZUsize!(1))
            .group_width(1)
            .build()
            .unwrap();
        let timeout = Duration::from_secs(10);
        let wide = Placement::Wide { near: 0 };
        let local = Placement::Local(0);

        // Hold the sole worker with an unrelated source.
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        pool.spawn_sourced(local, 99, move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        started_rx.recv_timeout(timeout).unwrap();

        // Queue a 32-job burst from source 10, followed by 2 Wide jobs from source 20 and
        // 1 Local job from source 30.
        let (done_tx, done_rx) = mpsc::channel();
        for seq in 0..32usize {
            let done_tx = done_tx.clone();
            pool.spawn_sourced(wide, 10, move || done_tx.send((10u64, seq)).unwrap());
        }
        for seq in 0..2usize {
            let done_tx = done_tx.clone();
            pool.spawn_sourced(wide, 20, move || done_tx.send((20u64, seq)).unwrap());
        }
        pool.spawn_sourced(local, 30, move || done_tx.send((30u64, 0usize)).unwrap());

        release_tx.send(()).unwrap();
        let completed: Vec<_> = (0..35)
            .map(|_| done_rx.recv_timeout(timeout).unwrap())
            .collect();

        // Source 30 (Local) and source 20 (Wide) both interleave at the head instead of waiting
        // behind all 32 jobs of source 10.
        let pos_30 = completed.iter().position(|&(src, _)| src == 30).unwrap();
        let pos_20_first = completed.iter().position(|&(src, _)| src == 20).unwrap();
        let pos_20_second = completed.iter().rposition(|&(src, _)| src == 20).unwrap();
        assert!(
            pos_30 <= 2,
            "local co-tenant waited too long: {completed:?}"
        );
        assert!(
            pos_20_first <= 2 && pos_20_second <= 4,
            "wide co-tenant waited behind burst: {completed:?}"
        );

        // Every individual source preserves strict arrival FIFO.
        for source in [10u64, 20, 30] {
            let seqs: Vec<_> = completed
                .iter()
                .filter(|&&(src, _)| src == source)
                .map(|&(_, seq)| seq)
                .collect();
            let expected: Vec<_> = (0..seqs.len()).collect();
            assert_eq!(seqs, expected, "FIFO broken for source {source}");
        }
    }
}
