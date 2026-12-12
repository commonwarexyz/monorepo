//! The pool of workers that poll ordinary tasks.
//!
//! [`Pool`] is the state the workers share: each worker's mailbox, timers,
//! and the shared end of its run queue, plus the pool-wide global queue, the
//! pool's idle state, and the shutdown barrier. The runner creates it before
//! any worker starts, every worker reaches it through the runner's shared
//! services, and every task's header holds a weak reference to it, so a wake
//! from any thread can find the task's pool without keeping the pool alive.
//! [`Threads`] starts the workers after worker zero, each on a thread of its
//! own, and joins them at shutdown.
//!
//! [`Threads`]: crate::iouring::runtime::Threads
//!
//! [`Idle`] tracks idle publications and search responsibility, and selects
//! pool workers to wake, holding the unparkers that deliver the notifications.
//! [`super::idle`] describes the parking sequence and wake policy.
//!
//! Each worker's [`Timers`] holds the sleeps registered on it. The pool keeps
//! them so that a busy worker can expire the overdue timers of a peer stalled
//! in a long poll (see [`super::timers`]).
//!
//! # Placement
//!
//! Delivery on a nonclosing worker of the task's pool calls [`Pool::place`]. A
//! woken runnable ([`Origin::Wake`]) is always admitted. A new task's first
//! ([`Origin::Spawn`]) is admitted when the pool has one worker, or when the
//! run queue is empty and it is the first spawn of the task or root poll that
//! runs on the worker. A spawn while no such poll runs, as from a callback, is
//! admitted whenever the run queue is empty. Admitted runnables, and those
//! handed back by a pending poll, are pushed as [`Pool::enqueue`] describes,
//! which can offer a stealable backlog to a parked worker or export runnables
//! from a full queue. Delivery from anywhere else, and a first runnable refused
//! by placement, use [`Pool::inject`]. Queue exports use the same path, with a
//! batch when moving the newest half. Other workers can steal from the run
//! queue.
//!
//! A poll that spawns twice usually spawns more or goes on running, so its
//! children would wait behind it. The second spawn of a poll in a pool of more
//! than one worker therefore takes the first back if it is still alone in the
//! run queue and no thief has claimed it, and queues both in the global queue
//! under one lock ([`Pool::inject_pair`]). The push wakes up to two parked
//! workers, and takes return the two one at a time, so neither waits in a
//! taker's run queue behind the other. If a steal took the first, or a wake has
//! since queued another runnable beside it, the second spawn goes to the global
//! queue alone. Every later spawn of the poll goes there as well. The poll's
//! record on the worker's thread tracks its spawns, so the placement adds no
//! state to the run queue.
//!
//! [`Shift`] checks the global queue first on forced picks, at most [global
//! queue interval] picks apart. A worker whose polls are long gets them sooner:
//! each forced pick that finds the global queue nonempty reads the clock once,
//! and the next countdown is scaled so that forced picks come about
//! [`GLOBAL_CHECK`] apart, shrinking at once, growing at most to twice the
//! picks since the last reading, and never below [`MIN_SPAN`] picks, so the run
//! queue keeps every other pick. A forced pick that finds the global queue
//! empty reads no clock, unless pacing has cut the span and an interval of
//! picks has passed since the last reading, so a cut span recovers while the
//! global queue stays empty. The first reading, and the first after an idle
//! wait, only starts the measurement, and an idle wait doubles a cut span
//! toward the interval. Other picks try the local queue first. An empty local
//! queue prompts a global take if its mirror is nonzero, and an empty global
//! take falls back to the local queue. A global take appends a batch only when
//! the run queue has room below half full. A forced pick whose countdown a
//! measured rate of long polls has cut below the interval, by a worker with
//! peers whose run queue holds at most one runnable, takes only the runnable it
//! polls next ([`Pool::take_one`]): what else it took would wait behind that
//! runnable's next poll, alone where no thief takes it, while workers with
//! shorter polls reach the global queue sooner. Its next take moves a share
//! again, so a worker whose every poll is long still drains a stream of global
//! work. A worker whose run queue stays at least half full can take at most one
//! global runnable per forced pick.
//!
//! [global queue interval]: crate::iouring::Config::with_global_queue_interval
//!
//! # Run queues
//!
//! Each pool worker queues its runnables in a run queue, a [`LocalQueue`] of
//! [`CAPACITY`] that only it pushes into and pops from. A push into a full run
//! queue moves its newest half and the new runnable into the global queue in
//! one batch, keeping the oldest half in the run queue. If a thief's claim
//! prevents that split, only the new runnable goes to the global queue.
//!
//! A claim keeps its slots, and every slot the owner pops past it, out of use
//! until the thief has read the claimed values and released it, so a run queue
//! the owner has emptied can still have no room. A pool of one worker has no
//! thief, so its run queue is exclusive and pops without an atomic exchange.
//!
//! A take from the global queue returns the runnable the caller polls next and
//! queues the rest of its share in the run queue, no more than it has room for
//! and no more than would fill it to half. A runnable a take queues therefore
//! lands in the oldest half, which an overflow keeps, so it is polled before
//! an overflow could send it back. A run queue already half full gets none,
//! and the take moves only the runnable the caller polls next.
//!
//! [`CAPACITY`]: super::queue::CAPACITY
//!
//! # Global queue
//!
//! [`Global`] owns the global queue and the mirror of its length, and
//! [`Queues`] groups it with the shared ends of the run queues. The queue is a
//! [`VecDeque`] behind one pool-wide mutex, with its length mirrored in an
//! atomic. Workers read the mirror to decide whether there is anything to take,
//! so observing zero, the common case, avoids the lock. A nonzero observation
//! can be stale by the time the lock is acquired.
//!
//! [`Global`]: super::queues::Global
//! [`VecDeque`]: std::collections::VecDeque
//!
//! A take moves a share into the taking worker's run queue under one lock. The
//! share is one runnable more than an even split between the workers, within
//! the cap above, and that cap also bounds a take's work under the lock to half
//! a run queue and one runnable more. Runnables a thief offered (see
//! [Stealing](#stealing)), or a poll's first two spawns exported as a pair (see
//! [Placement](#placement)), form a range that a share stops before, and a take
//! in that range moves only the runnable the caller polls next. Ordinary shares
//! resume after it. A paced take of one ([`Pool::take_one`]) pops only the
//! oldest runnable (see [Placement](#placement)). The mirror is stored only
//! under the lock, so its stores follow the queue's own order. A take stores it
//! after its pushes into the run queue, so a worker that reads the length a
//! take left also sees the runnables it moved.
//!
//! ```text
//! push   lock, refuse if closed, append, store the length, unlock, fence,
//!        wake
//! take   load the length (zero: done), lock, move a share into the run queue,
//!        or only one runnable in the offered range, store the length, unlock
//! pop    load the length (zero: done), lock, take only the oldest, counting
//!        it against the offered range, store the length, unlock
//! offer  as push, into the offered range
//! close  lock, refuse later pushes, store zero, take the rest, unlock,
//!        discard what was taken
//! ```
//!
//! # Stealing
//!
//! A pool worker with peers can search when it holds or obtains a search count
//! ([`Searcher::search`]). [`Queues::steal`] scans the other workers' run
//! queues from a random starting point and stops at the first successful steal.
//! It takes half of an unclaimed backlog, rounded down, when the destination
//! has at least half its slots free, taking a lone runnable only if a spawn
//! queued it (see below). It queues what it took in its own run queue,
//! without the spawn mark, and runs again, so a runnable it took alone cannot
//! be stolen again before its poll. A push offers its run queue to a parked
//! worker only once [`KICK`] runnables are queued, so a lone runnable moves
//! only to a worker that is already looking for work.
//!
//! A new task's first runnable, which a spawn keeps on its worker only while
//! nothing else is queued there, can be stolen even while alone. A spawn asks
//! for concurrency, and its spawner, still in its poll, usually goes on
//! running, so its child should not wait for that poll to return. A poll that
//! spawns once leaves its child alone in the run queue with the spawn mark,
//! where a searching worker can take it. A poll that spawns again takes the
//! first child back on its second spawn and exports both as a pair, and its
//! later spawns go to the global queue (see Placement). The spawn sets the
//! spawn mark in the run queue's tail as it pushes the runnable, and a claim
//! reads the mark beside the tail it loads anyway. Any other lone runnable
//! stays with its owner. A woken runnable's owner usually polls it next, so
//! taking it would mostly split tasks that work together on one worker. A
//! steal publishes what it moves without the spawn mark, so a runnable stolen
//! alone stays with its thief, which offers it to the other workers before
//! callbacks or an exit (see below).
//!
//! Two limits follow. A woken lone runnable waits for its owner, behind a long
//! poll included. A spawned lone runnable wakes no parked worker, since
//! [`KICK`] is two, so it moves only if a worker searches, or looks before
//! parking, while it waits.
//!
//! The steal records what it moved in the thief's run queue as the stolen
//! range, which lasts until the thief has popped each of those runnables.
//! While any is left, the thief moves the runnables the steal left to the
//! global queue ([`Pool::offer`]) before it runs a nonempty callback batch, and
//! before it destroys its root when its drive loop ends on a failure or an
//! unwind. There the other workers can take them, and the push wakes a parked
//! worker if it claims one. Takes return offered runnables one at a time, so
//! none waits in a taker's run queue behind another. A callback or a root
//! destructor that waits for a task its worker stole therefore does not wait
//! on that worker. A task's poll that waits for one does: the thief polls its
//! run queue in order, and a forced global pick can poll an unrelated task
//! first.
//!
//! [`super::queue`] describes the claim and copy, and [`super::idle`]
//! describes the search cap and how a backlog wakes a worker.
//!
//! # Lifecycle
//!
//! Worker zero runs on the runner's thread. It starts the others one at a time,
//! each creating its io_uring ring and joining the shutdown barrier before the
//! next starts, and builds the root only once all of them run. The root of
//! every other worker ends when worker zero stops the pool.
//!
//! ```text
//! worker zero                            worker i (1..n)
//!   Pool::with_map (mailboxes, run
//!     queues, timers, parkers)
//!   enter, start worker i ------------->   enter, report ready
//!   build and drive the root               drive tasks
//!   root ends: close the task set,
//!     then the global queue
//!   abort the supervision tree
//!   stop the pool --------------------->   root ends
//!   discard its run queue                  discard its run queue
//!   drain all shards, starting at 0        drain all shards, starting at its own
//!   finish <=========== barrier ==========> finish
//!   close mailbox, drop inbox,             close mailbox, drop inbox,
//!     close timers,                          close timers,
//!     destroy io_uring ring                  destroy io_uring ring
//!   join <------------------------------   exit
//!   take a failure reported late
//! ```
//!
//! Shutdown closes the task set before the global queue, so a runnable the
//! closed queue refuses belongs to a task that teardown clears or already has
//! cleared, and so does a runnable a worker discards from its own run queue. A
//! worker still driving may steal from the run queue of one that is cleaning
//! up. It polls what it took, offers it to the global queue, or discards it in
//! its own cleanup, before it reaches the barrier. An offer into a closed
//! global queue discards it, since the task set closed first.
//!
//! On the runner's normal path the pool stops after the supervision tree is
//! aborted, so the other workers destroy only cancelled tasks and the runner's
//! metrics task. A worker that failed earlier is the exception. It drains the
//! set as soon as the pool closes. Worker zero stops the pool from its own
//! cleanup, so an unwind that skips the runner's shutdown still releases the
//! barrier.
//!
//! No worker closes its mailbox or its timers, drops the messages it took from
//! its mailbox, or destroys its io_uring ring until every pool worker has
//! drained the set and finished its last poll, since a task polled on one
//! worker can hold registrations on another, whose mailbox forwards their
//! results and whose timers its sleeps poll.
//!
//! The barrier's state is [`Closing`], under a lock of its own: `closed`
//! releases the workers waiting in [`Pool::wait_closed`], `stopped` ends the
//! roots of the workers after worker zero, and `active` counts the workers
//! [`Pool::finish`] waits for. One condition variable signals both the close
//! and the last finish.

use super::{
    idle::{Idle, Lowest, MAX_WORKERS, Near, Searcher},
    queue::{Overflow, Push},
    queues::{LocalQueue, Queues, Ready},
    task::{Polling, Runnable, SpawnPlacement},
    timers::Timers,
};
use crate::iouring::{
    engine::{
        mailbox::{Mailbox, Message},
        park::Parker,
    },
    placement::WorkerMap,
};
use crossbeam_utils::CachePadded;
use std::{
    iter, mem,
    sync::Arc,
    time::{Duration, Instant},
};

cfg_if::cfg_if! {
    if #[cfg(feature = "loom")] {
        use loom::sync::{Condvar, Mutex, MutexGuard};
    } else {
        use commonware_utils::sync::{Condvar, Mutex, MutexGuard};
    }
}

/// Run queue length at which a push offers the backlog to a parked worker. A
/// lone runnable wakes no one, even a spawned one that a searching worker could
/// steal: its owner usually polls it next, sooner than a woken peer could.
pub const KICK: usize = 2;

/// Time a busy pool worker aims to leave between forced checks of the global
/// queue, so global work waits about as long behind long polls as behind short
/// ones. The configured interval still bounds the picks between them.
pub const GLOBAL_CHECK: Duration = Duration::from_micros(200);

/// [`GLOBAL_CHECK`] in nanoseconds, for pacing's integer arithmetic.
const GLOBAL_CHECK_NANOS: u64 = GLOBAL_CHECK.as_nanos() as u64;

/// Fewest picks between forced checks of the global queue, so a worker keeps
/// polling its own run queue at least every other pick while global work waits.
pub const MIN_SPAN: u32 = 2;

/// Why a runnable is delivered, which decides whether a pool worker keeps it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// A wake published the runnable of an existing task.
    Wake,
    /// The runnable is a new task's first.
    Spawn,
}

/// Where [`Pool::place`] put a runnable, and what the caller still pushes into
/// the global queue once it holds no worker borrow.
pub enum Placed {
    /// The runnable is in the worker's run queue, or was exported from it.
    Local,
    /// The caller pushes the runnable through [`Pool::inject`].
    Global(Runnable),
    /// The caller pushes both runnables, oldest first, through
    /// [`Pool::inject_pair`].
    GlobalPair(Runnable, Runnable),
}

/// Progress of the pool's shutdown, guarded by its own lock and signaled
/// through the pool's `progress` condition variable.
struct Closing {
    /// Whether worker zero has closed the task set and the global queue. Pool
    /// workers wait for it before they drain the set.
    closed: bool,
    /// Whether worker zero has stopped the pool, which ends the root of every
    /// other worker.
    stopped: bool,
    /// Workers that have entered the barrier and not yet finished, which may
    /// still poll a task or clear one from the set.
    active: usize,
}

/// State shared by a pool's workers, the wakers of its tasks, and its runner.
pub struct Pool {
    /// The idle set and the search count, whose drop checks that every worker
    /// withdrew from the set and returned its count. First, so that check runs
    /// before the other fields drop. Padded, like the global queue and its
    /// length, so parks, pushes, and takes do not contend for one cache line.
    idle: CachePadded<Idle>,
    /// Which workers share a cache domain, when the pool's homes lie in two
    /// or more domains, each within one. Read-mostly: only a refused home and
    /// a worker's drift out of or back into its home's domain write it. Off
    /// the idle state's line, and only orders claims.
    map: Option<WorkerMap>,
    /// Every pool worker's mailbox, indexed by worker.
    mailboxes: Box<[Arc<Mailbox>]>,
    /// The global queue and the shared end of every pool worker's run queue.
    queues: Queues,
    /// Every pool worker's sleep timers, indexed by worker.
    timers: Box<[Arc<Timers>]>,
    /// Shutdown progress, which workers wait on through `progress`.
    closing: Mutex<Closing>,
    /// Signaled when the pool closes and when the last active worker
    /// finishes.
    progress: Condvar,
}

impl Pool {
    /// [`Self::with_map`] without a map.
    #[cfg(test)]
    pub fn new(workers: usize) -> (Self, Vec<Parker>) {
        Self::with_map(workers, None)
    }

    /// [`Self::with_map`] over [`WorkerMap::fake`] domains of `blocks`
    /// workers each, in worker order. Under Loom, every thread looks up as on
    /// CPU one ([`WorkerMap::current`]), so a push from outside the pool
    /// prefers the second block's workers, and a model can make that
    /// preference differ from the lowest published worker.
    #[cfg(all(test, feature = "loom"))]
    pub fn mapped(blocks: &[usize]) -> (Self, Vec<Parker>) {
        Self::with_map(blocks.iter().sum(), WorkerMap::fake(blocks))
    }

    /// The state for a pool of `workers` workers, with a mailbox and an empty
    /// run queue for each, and the parker of each worker's word, in worker
    /// order. `map` records which workers share a cache domain, if the
    /// workers' homes span two or more. Each worker must start with its
    /// parker. Panics unless there are between one and [`MAX_WORKERS`]
    /// workers.
    pub fn with_map(workers: usize, map: Option<WorkerMap>) -> (Self, Vec<Parker>) {
        // The idle set has one bit per worker.
        assert!(
            (1..=MAX_WORKERS).contains(&workers),
            "an io_uring pool must have 1 to {MAX_WORKERS} workers"
        );
        let parkers: Vec<Parker> = (0..workers).map(|_| Parker::new()).collect();
        let mailboxes = parkers
            .iter()
            .map(|parker| Arc::new(Mailbox::new(parker.unparker())))
            .collect();

        // Every worker's timers count from one origin, so that a peer
        // converts its time once to check all of them.
        let origin = Instant::now();

        let pool = Self {
            idle: CachePadded::new(Idle::new(parkers.iter().map(Parker::unparker).collect())),
            map,
            mailboxes,
            queues: Queues::new(workers),
            timers: (0..workers)
                .map(|_| Arc::new(Timers::new(origin)))
                .collect(),
            closing: Mutex::new(Closing {
                closed: false,
                stopped: false,
                active: 0,
            }),
            progress: Condvar::new(),
        };
        (pool, parkers)
    }

    /// Number of workers in the pool, worker zero included.
    pub fn workers(&self) -> usize {
        self.mailboxes.len()
    }

    /// The map of which workers share a cache domain, unless the pool has
    /// none, a home was refused, or a worker last woke outside its home's
    /// domain.
    #[inline]
    pub fn map(&self) -> Option<&WorkerMap> {
        self.map.as_ref().filter(|map| map.is_enabled())
    }

    /// Stop using the worker map for good, since worker `index`'s home was
    /// refused.
    pub fn refuse_home(&self, index: u32) {
        if let Some(map) = &self.map {
            map.refuse(index);
        }
    }

    /// Records whether worker `index` runs in its home's domain, after a
    /// blocking wait. Without a map, nothing.
    #[inline]
    pub fn check_home(&self, index: u32) {
        if let Some(map) = &self.map {
            map.check_current(index);
        }
    }

    /// The part of worker `index` in searching and waking, unpublished and
    /// holding no count. Panics if `index` is outside the pool. The caller must
    /// not create a second live searcher for the same worker.
    pub fn searcher(&self, index: u32) -> Searcher<'_> {
        Searcher::for_worker(&self.idle, &self.queues, index)
    }

    /// Mailbox of worker `index`. Panics if the index is outside the pool.
    pub fn mailbox(&self, index: u32) -> &Arc<Mailbox> {
        &self.mailboxes[index as usize]
    }

    /// Shared end of worker `index`'s run queue, whose owner the worker takes
    /// when it starts. Panics if the index is outside the pool.
    pub fn queue(&self, index: u32) -> &LocalQueue {
        self.queues.local(index)
    }

    /// Every pool worker's sleep timers, in worker order.
    pub fn timers(&self) -> &[Arc<Timers>] {
        &self.timers
    }

    /// Lock the shutdown progress.
    fn closing(&self) -> MutexGuard<'_, Closing> {
        cfg_if::cfg_if! {
            if #[cfg(feature = "loom")] {
                let closing = self.closing.lock().unwrap();
            } else {
                let closing = self.closing.lock();
            }
        }
        closing
    }

    /// Wait on `progress` with `closing` held, returning the guard once
    /// signaled or woken spuriously. Callers recheck their condition.
    fn wait<'a>(&self, closing: MutexGuard<'a, Closing>) -> MutexGuard<'a, Closing> {
        cfg_if::cfg_if! {
            if #[cfg(feature = "loom")] {
                self.progress.wait(closing).unwrap()
            } else {
                let mut closing = closing;
                self.progress.wait(&mut closing);
                closing
            }
        }
    }

    /// Queue `runnable` for any worker and wake a parked one, or discard it
    /// once the queue has closed. The task set closed first, so teardown clears
    /// its task or already has.
    ///
    /// `from` is the pushing pool worker, or `None` for a thread outside the
    /// pool, which orders the claim when the pool spans cache domains.
    #[inline]
    pub fn inject(&self, runnable: Runnable, from: Option<u32>) {
        self.inject_batch(iter::once(runnable), from);
    }

    /// Queue two new tasks' first runnables, oldest first, for any worker under
    /// one lock and wake up to two parked workers, or discard them once the
    /// queue has closed. Takes return them one at a time (see
    /// [`Global::push_offered`]), so a worker that takes the first cannot keep
    /// the second waiting behind it.
    ///
    /// [`Global::push_offered`]: super::queues::Global::push_offered
    pub fn inject_pair(&self, first: Runnable, second: Runnable, from: Option<u32>) {
        self.inject_offered([first, second].into_iter(), 2, from);
    }

    /// Move the runnables that the last steal into a pool worker's run queue
    /// `ready` published and that the worker has not popped yet (see
    /// [`Ready::stolen`]) into the global queue under one lock, and wake a
    /// parked worker, as [`Self::inject`] does, so any worker can take them.
    /// Takes return them one at a time (see [`Global::push_offered`]), so each
    /// stays reachable by any worker until its poll. Only the owner's pops
    /// take from `ready`, so a runnable a thief's claim holds stays with that
    /// thief. With none left, this takes no lock and wakes no worker. The
    /// caller owns `ready` for worker `index` in this pool.
    ///
    /// May run with the worker's `Local` mutably borrowed, as
    /// [`Self::enqueue`] may.
    ///
    /// [`Ready::stolen`]: super::queue::Owner::stolen
    /// [`Global::push_offered`]: super::queues::Global::push_offered
    #[cold]
    pub fn offer(&self, ready: &mut Ready, index: u32) {
        if ready.stolen() == 0 {
            return;
        }
        self.inject_offered(iter::from_fn(|| ready.pop_stolen()), 1, Some(index));
    }

    /// Queue `runnables` for any worker under one lock, in the range that
    /// takes return one at a time, and wake up to `wakes` parked workers, or
    /// discard them once the queue has closed.
    fn inject_offered<I: Iterator<Item = Runnable>>(
        &self,
        runnables: I,
        wakes: usize,
        from: Option<u32>,
    ) {
        match self.queues.global().push_offered(runnables) {
            // With a map, the claims prefer the workers near the pusher, and
            // otherwise take the lowest published workers.
            Ok(()) => match self.map() {
                None => self.idle.notify_global_n(wakes, Lowest),
                Some(map) => self.idle.notify_global_n(wakes, Near::of(map, from)),
            },
            // Discarded after the lock is released.
            Err(refused) => {
                for runnable in refused {
                    runnable.discard();
                }
            }
        }
    }

    /// Queue `runnables` for any worker under one lock and wake a parked
    /// worker, or discard them once the queue has closed, as [`Self::inject`]
    /// does.
    fn inject_batch<I: Iterator<Item = Runnable>>(&self, runnables: I, from: Option<u32>) {
        // Discarded after the lock is released.
        if let Err(refused) = self.push_batch(runnables, from) {
            for runnable in refused {
                runnable.discard();
            }
        }
    }

    /// Queue `runnables` for any worker under one lock and wake a parked
    /// worker. Once the queue has closed, returns them for the caller to
    /// discard.
    fn push_batch<I: Iterator<Item = Runnable>>(
        &self,
        runnables: I,
        from: Option<u32>,
    ) -> Result<(), I> {
        self.queues.global().push(runnables)?;

        // With a map, the claim prefers the workers near the pusher, and
        // otherwise takes the lowest published worker.
        match self.map() {
            None => self.idle.notify_global(Lowest),
            Some(map) => self.idle.notify_global(Near::of(map, from)),
        }
        Ok(())
    }

    /// Whether the mirror reports runnables in the global queue. This hint
    /// takes no queue lock, and either answer can be stale.
    pub fn has_global(&self) -> bool {
        !self.queues.global().is_empty()
    }

    /// Take only the oldest global runnable, ordinary or offered, for the
    /// caller to poll next, queueing nothing.
    #[inline]
    #[must_use]
    pub fn take_one(&self) -> Option<Runnable> {
        self.queues.global().pop()
    }

    /// Take a share of the global queue: one runnable more than an even split
    /// between the workers, stopping before the range of offered runnables, or
    /// only the oldest within that range, as [`Global::take`] describes. The
    /// caller owns `ready` for a worker in this pool and must poll or discard
    /// the returned runnable.
    ///
    /// [`Global::take`]: super::queues::Global::take
    #[inline]
    #[must_use]
    pub fn take(&self, ready: &mut Ready) -> Option<Runnable> {
        self.queues.global().take(ready, || self.workers())
    }

    /// Place `runnable`, delivered for `origin`, in a pool worker's run queue
    /// `ready`, or hand it back for the global queue, as the module
    /// documentation's placement section describes. A woken runnable is always
    /// pushed as [`Self::enqueue`] does, and an admitted first runnable as
    /// [`Self::enqueue_spawned`] does. What the result holds, the caller pushes
    /// into the global queue once it holds no worker borrow. A spawn belongs
    /// to the poll running on the current thread, if any. The caller owns
    /// `ready` for worker `index` in this pool, and the runnable belongs to
    /// this pool's task set.
    #[inline]
    pub fn place(
        &self,
        ready: &mut Ready,
        index: u32,
        origin: Origin,
        runnable: Runnable,
    ) -> Placed {
        if matches!(origin, Origin::Wake) {
            self.enqueue(ready, index, runnable);
            return Placed::Local;
        }
        if self.workers() == 1 {
            self.enqueue_spawned(ready, index, runnable);
            return Placed::Local;
        }

        match Polling::take_spawn_placement() {
            SpawnPlacement::Burst => Placed::Global(runnable),
            // The pop fails if a thief took the first spawn or a wake queued
            // another runnable beside it, and then the second goes alone.
            SpawnPlacement::Lone => match ready.pop_lone_marked() {
                Some(first) => Placed::GlobalPair(first, runnable),
                None => Placed::Global(runnable),
            },
            placement @ (SpawnPlacement::OutsidePoll | SpawnPlacement::First) => {
                if !ready.is_empty() {
                    return Placed::Global(runnable);
                }

                // Only a poll's first spawn, and only if the push left it
                // alone in the run queue, can be taken back by its next spawn.
                let pushed = ready.push_marked(runnable);
                if matches!(placement, SpawnPlacement::First) && matches!(pushed, Push::Pushed(_)) {
                    Polling::remember_spawn_candidate();
                }
                self.queued(pushed, index);
                Placed::Local
            }
        }
    }

    /// Queue `runnable` in a pool worker's run queue `ready`, offering a
    /// backlog of [`KICK`] or more to a parked worker. A full run queue moves
    /// its newest half and the runnable into the global queue, or only the
    /// runnable while a thief holds a claim on it. The caller owns `ready` for
    /// a worker in this pool, and the runnable belongs to this pool's task
    /// set. Closing the global queue discards exports, leaving local cleanup
    /// to drain `ready`.
    ///
    /// May run with the worker's `Local` mutably borrowed. Queueing and
    /// discarding runnable references must not invoke user code.
    #[inline]
    pub fn enqueue(&self, ready: &mut Ready, index: u32, runnable: Runnable) {
        let push = ready.push(runnable);
        self.queued(push, index);
    }

    /// Queue a new task's first runnable as [`Self::enqueue`] does, marked
    /// so that another worker can steal it even while it is alone in the run
    /// queue.
    #[inline]
    pub fn enqueue_spawned(&self, ready: &mut Ready, index: u32, runnable: Runnable) {
        let push = ready.push_marked(runnable);
        self.queued(push, index);
    }

    /// Finish a push into worker `index`'s run queue as [`Self::enqueue`]
    /// describes: kick for a backlog, or move what a full run queue handed
    /// back into the global queue.
    #[inline]
    fn queued(&self, push: Push<'_, Runnable>, index: u32) {
        match push {
            Push::Pushed(len) => {
                // The length comes from the push's head snapshot, so a steal
                // that raced the push can leave it one too high and kick for a
                // lone runnable. That costs one wake.
                if len >= KICK && self.workers() > 1 {
                    self.idle.kick();
                }
            }
            Push::Overflow(batch, runnable) => self.overflow(batch, runnable, index),
            Push::Claimed(runnable) => self.inject(runnable, Some(index)),
        }
    }

    /// Move a full run queue's newest half, then `runnable`, into the global
    /// queue in one batch. A closed queue hands them back, and they are
    /// discarded. The task set closed first, so teardown clears their tasks.
    #[inline(never)]
    fn overflow(&self, batch: Overflow<'_, Runnable>, runnable: Runnable, index: u32) {
        #[cfg(test)]
        tests::before_overflow(self);
        self.inject_batch(batch.chain(iter::once(runnable)), Some(index));
    }

    /// Count one more pool worker that shutdown waits for. Each worker enters
    /// before it reports itself ready, so [`Self::finish`] waits for every
    /// worker that started. Each worker calls this once and must later call
    /// `finish` once. Startup must end before any worker can finish.
    pub fn enter(&self) {
        self.closing().active += 1;
    }

    /// Close the global queue, discarding its runnables, and release the
    /// workers waiting for the pool to close. The caller has closed the task
    /// set, so teardown clears each discarded runnable's task or already has.
    pub fn close(&self) {
        // Refuse later pushes and take what is queued under one lock, so every
        // runnable is either discarded here or handed back to its pusher.
        let runnables = self.queues.global().close();

        // Releasing references runs no user code, since each task is still
        // retained for teardown or its future is already gone.
        for runnable in runnables {
            runnable.discard();
        }

        // Release every worker waiting in `wait_closed`.
        self.closing().closed = true;
        self.progress.notify_all();
    }

    /// End the root of every pool worker other than worker zero. Worker zero
    /// must call this before it reaches [`Self::finish`], while every pool
    /// mailbox is still open. Ending a worker's root starts its shutdown.
    /// Repeated calls do nothing.
    pub fn stop(&self) {
        // Set the flag before waking the roots, so a root polled after its wake
        // sees it and one not polled yet sees it on its first poll.
        {
            let mut closing = self.closing();
            if closing.stopped {
                return;
            }
            closing.stopped = true;
        }

        // Worker zero polls the runner's root rather than a stop root, so it
        // is skipped. The others close their mailboxes only after the shutdown
        // barrier, which worker zero has not reached yet, so every send
        // succeeds.
        for mailbox in self.mailboxes.iter().skip(1) {
            let _ = mailbox.send(Message::WakeRoot);
        }
    }

    /// Whether worker zero has stopped the pool.
    pub fn is_stopped(&self) -> bool {
        self.closing().stopped
    }

    /// Block until the pool has closed. A pool worker must wait here before it
    /// drains the task set, so one that stopped early after a failure drains
    /// only a closed set.
    pub fn wait_closed(&self) {
        let mut closing = self.closing();

        // Recheck after every wakeup, since one can be spurious.
        while !closing.closed {
            closing = self.wait(closing);
        }
    }

    /// Record that the calling worker polls and clears no more tasks, then
    /// block until every other pool worker has done the same.
    ///
    /// Each worker calls this exactly once after [`Self::enter`], after the
    /// pool has closed, its run queue is discarded, and its task-set drain has
    /// finished. Startup must have ended. Mailboxes and io_uring rings remain
    /// open until this returns.
    pub fn finish(&self) {
        let mut closing = self.closing();
        closing.active -= 1;

        // The last worker to finish releases the others.
        if closing.active == 0 {
            self.progress.notify_all();
            return;
        }

        // The others wait for it, rechecking after every wakeup, since one can
        // be spurious.
        while closing.active != 0 {
            closing = self.wait(closing);
        }
    }
}

/// What a pool worker's [`Shift::step`] picked.
pub enum Pick {
    /// The oldest runnable in the worker's run queue.
    Ready(Runnable),
    /// The run queue and the global queue's mirror were both empty.
    Empty,
    /// Take from the global queue, through [`Shift::take_global`]: the
    /// countdown ran out or the run queue was empty, and the mirror was
    /// nonzero.
    Global {
        /// Whether the countdown ran out after a measured rate of long polls
        /// cut it below the interval.
        paced: bool,
    },
}

/// One pool worker's pick cadence for one drive loop: how many picks are left
/// before the one that looks at the global queue first, how far apart those
/// forced picks come, and the policy of that fallback. It names no worker
/// state, so the caller supplies the run queue pop and keeps its own borrow
/// scope around it.
pub struct Shift<'a> {
    /// The worker's pool.
    pool: &'a Pool,
    /// Picks left until the one that looks at the pool's global queue first.
    until_global: u32,
    /// Configured interval, the most picks between forced global checks. An
    /// empty run queue can trigger an earlier check.
    interval: u32,
    /// Picks between the last forced check and the next, paced by time
    /// between [`MIN_SPAN`] and `interval`.
    span: u32,
    /// When pacing last read the clock, or `None` before the first reading
    /// and after an idle wait.
    checked: Option<Instant>,
    /// Picks of the forced checks since that reading that read no clock.
    skipped: u64,
    /// Whether the last global take moved only the runnable polled next, so
    /// that the next one moves a share.
    took_one: bool,
}

impl<'a> Shift<'a> {
    /// A cadence for a worker of `pool` that looks at the global queue first
    /// at most every `interval` picks, and about every [`GLOBAL_CHECK`] when
    /// its polls are long. `interval` must be nonzero.
    pub const fn new(pool: &'a Pool, interval: u32) -> Self {
        Self {
            pool,
            until_global: interval,
            interval,
            span: interval,
            checked: None,
            skipped: 0,
            took_one: false,
        }
    }

    /// Pick what to poll next: the global queue when the countdown runs out and
    /// its mirror is nonzero, otherwise what `pop` returns from the worker's
    /// run queue, otherwise the global queue if its mirror is nonzero. A forced
    /// pick reads the mirror, and the clock only as [`Self::force`] describes.
    /// A local hit between forced picks reads neither.
    // The worker's drive loop is instantiated in the caller's crate, so its
    // common pick path needs to be available for inlining there.
    #[inline]
    pub fn step(&mut self, pop: impl FnOnce() -> Option<Runnable>) -> Pick {
        // The countdown counts every pick, so runnables queued here cannot keep
        // the global queue waiting however fast they requeue. A countdown keeps
        // a division and the clock off this path.
        self.until_global -= 1;
        if self.until_global == 0
            && let Some(paced) = self.force()
        {
            return Pick::Global { paced };
        }
        if let Some(runnable) = pop() {
            return Pick::Ready(runnable);
        }
        if self.pool.has_global() {
            Pick::Global { paced: false }
        } else {
            Pick::Empty
        }
    }

    /// The forced pick, once the countdown has run out: restart the countdown
    /// from the span, and return whether the pick is paced if the global
    /// queue's mirror is nonzero, so the pick takes from it, or `None` if it is
    /// zero. A pick that finds the mirror nonzero reads the clock to pace the
    /// span. One that finds it zero reads the clock only while pacing holds the
    /// span below the interval and an interval of picks has passed since the
    /// last reading, so a span cut by long polls recovers while the global
    /// queue stays empty, and a span at the interval reads no clock. Out of
    /// line, so the inlined pick stays a decrement, a branch and a pop.
    #[cold]
    #[inline(never)]
    fn force(&mut self) -> Option<bool> {
        let global = self.pool.has_global();
        let overdue = self.span < self.interval
            && self.skipped.saturating_add(u64::from(self.span)) >= u64::from(self.interval);
        let paced = if global || overdue {
            self.pace()
        } else {
            // Nothing to take and no reading due, so no clock. The span's picks
            // count toward the next reading's rate.
            self.skipped = self.skipped.saturating_add(u64::from(self.span));
            false
        };
        self.until_global = self.span;
        global.then_some(paced)
    }

    /// Read the clock and rescale the span from the picks per time since the
    /// last reading, so that forced picks come about [`GLOBAL_CHECK`] apart.
    /// Returns whether a measured rate is below the interval, so recent polls
    /// were long. An interval of [`MIN_SPAN`] or less is never paced and reads
    /// no clock.
    fn pace(&mut self) -> bool {
        if self.interval <= MIN_SPAN {
            return false;
        }
        self.pace_at(Instant::now())
    }

    /// [`Self::pace`] with the clock read at `now`. The span shrinks at once,
    /// grows at most to twice the picks since the last reading, and stays
    /// between [`MIN_SPAN`] and the configured interval, so short polls keep
    /// the interval and a cut span recovers at once after many short picks. The
    /// first reading, and the first after an idle wait (see [`Self::rest`]),
    /// only starts the measurement and keeps the span. Such a reading is not
    /// paced.
    fn pace_at(&mut self, now: Instant) -> bool {
        let picks = mem::take(&mut self.skipped).saturating_add(u64::from(self.span));
        let Some(checked) = self.checked.replace(now) else {
            return false;
        };

        // Nanoseconds as u64 cover centuries, and the products saturate
        // rather than wrap.
        let elapsed = now.saturating_duration_since(checked).as_nanos();
        let elapsed = u64::try_from(elapsed).unwrap_or(u64::MAX).max(1);
        let rate = picks
            .saturating_mul(GLOBAL_CHECK_NANOS)
            .saturating_add(elapsed / 2)
            / elapsed;
        let span = rate.min(picks.saturating_mul(2));
        self.span = span.clamp(MIN_SPAN.into(), self.interval.into()) as u32;
        rate < u64::from(self.interval)
    }

    /// Forget the time since the last clock reading after an idle wait, whose
    /// length says nothing about the polls, so the next reading only restarts
    /// the measurement. The span doubles toward the interval and the countdown
    /// restarts from it, so a worker idle between bursts returns to the
    /// interval rather than keep a span it can no longer measure.
    #[inline]
    pub fn rest(&mut self) {
        self.checked = None;
        self.skipped = 0;
        self.span = self.span.saturating_mul(2).min(self.interval);
        self.until_global = self.span;
    }

    /// Return the oldest global runnable and append the rest of its capped
    /// share to `ready`, the worker's run queue. A `paced` pick (see
    /// [`Pick::Global`]) by a worker with peers whose run queue holds at most
    /// one runnable takes only the oldest, unless its last take did so too.
    /// Fall back to the oldest run queue runnable if the global queue was
    /// empty.
    #[inline]
    #[must_use]
    pub fn take_global(&mut self, ready: &mut Ready, paced: bool) -> Option<Runnable> {
        // A share queued behind a lone runnable whose recent polls were long
        // waits for that runnable's next poll, where no thief takes it, while
        // a peer with shorter polls may reach the global queue sooner. Such a
        // take moves only the runnable polled next. The take after it moves a
        // share again, so a worker whose every poll is long still drains a
        // stream of global work faster than one runnable per forced pick, and
        // a worker without peers always takes a share.
        let one = paced && !self.took_one && ready.len() <= 1 && self.pool.workers() > 1;
        self.took_one = one;
        let runnable = if one {
            self.pool.take_one()
        } else {
            self.pool.take(ready)
        };
        runnable.or_else(|| ready.pop())
    }

    /// Both steps of a pick on a bare run queue, for models that drive the real
    /// cadence without a worker.
    #[cfg(test)]
    #[must_use]
    pub fn next(&mut self, ready: &mut Ready) -> Option<Runnable> {
        match self.step(|| ready.pop()) {
            Pick::Ready(runnable) => Some(runnable),
            Pick::Empty => None,
            Pick::Global { paced } => self.take_global(ready, paced),
        }
    }
}

/// Pool fixtures, the hook that pauses a run queue at its overflow, and tests
/// of queueing, stealing, and shutdown.
#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::iouring::{
        engine::park::tests::notifications,
        sched::{
            idle::Searcher,
            queue::CAPACITY,
            queues::HALF,
            task::{
                Task,
                tests::{queue, refs, task_of},
            },
            tasks::Tasks,
        },
    };
    use commonware_utils::sync::Mutex;
    use std::{
        future::pending,
        panic::{AssertUnwindSafe, catch_unwind},
        ptr,
        sync::{
            Weak,
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        thread,
        time::Duration,
    };

    /// Bound on a test's wait for another thread.
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// How long a test watches for a thread that must stay blocked.
    const BLOCKED: Duration = Duration::from_millis(20);

    /// A callback for a pool's next run queue overflow, keyed by the pool's
    /// address.
    type OverflowHook = (usize, Box<dyn FnOnce() + Send>);

    /// Whether an overflow hook was ever installed, so overflows otherwise skip
    /// the lock.
    static OVERFLOW_HOOKS_ARMED: AtomicBool = AtomicBool::new(false);

    /// Callbacks each run once by the worker whose run queue overflows next.
    static OVERFLOW_HOOKS: Mutex<Vec<OverflowHook>> = Mutex::new(Vec::new());

    /// Run `hook` when a run queue of `pool` next overflows, after it hands
    /// over its newest half and before the batch reaches the global queue. The
    /// hook runs on the overflowing worker's thread once the hook list is
    /// unlocked, but while that worker's local state is borrowed, so it must
    /// not reach that state.
    pub fn on_next_overflow(pool: &Pool, hook: impl FnOnce() + Send + 'static) {
        OVERFLOW_HOOKS
            .lock()
            .push((ptr::from_ref(pool).addr(), Box::new(hook)));
        OVERFLOW_HOOKS_ARMED.store(true, Ordering::Release);
    }

    /// Remove the hook installed for this pool's next overflow, if any, and run
    /// it once the hook list is unlocked.
    pub(super) fn before_overflow(pool: &Pool) {
        if !OVERFLOW_HOOKS_ARMED.load(Ordering::Acquire) {
            return;
        }
        let key = ptr::from_ref(pool).addr();
        let hook = {
            let mut hooks = OVERFLOW_HOOKS.lock();
            hooks
                .iter()
                .position(|hook| hook.0 == key)
                .map(|at| hooks.swap_remove(at).1)
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    impl Pool {
        /// Queue `runnable` for any worker and wake a parked one, as
        /// [`Pool::inject`] does, but return it once the queue has closed.
        pub fn push(&self, runnable: Runnable) -> Result<(), Runnable> {
            self.push_batch(iter::once(runnable), None)
                .map_err(|mut refused| refused.next().unwrap())
        }

        /// Take the oldest runnable from the global queue.
        #[must_use]
        pub fn pop(&self) -> Option<Runnable> {
            self.queues.global().pop()
        }

        /// Whether the global queue has closed.
        pub fn is_closed(&self) -> bool {
            self.queues.global().is_closed()
        }

        /// The pool's idle state, through which its workers park and search and
        /// its pushes and kicks wake them.
        pub fn idle(&self) -> &Idle {
            &self.idle
        }

        /// Steal from the other run queues into worker `index`'s, as
        /// [`Queues::steal`] does.
        pub fn steal(&self, index: u32, start: usize, ready: &mut Ready) -> bool {
            self.queues.steal(index, start, ready)
        }

        /// Whether a run queue other than worker `index`'s holds a backlog a
        /// steal would take from, as [`Queues::has_stealable`] reports.
        pub fn has_stealable(&self, index: u32) -> bool {
            self.queues.has_stealable(index)
        }
    }

    /// A pool of `workers` workers with no runner, whose workers never wait,
    /// so their parkers are dropped.
    pub fn pool(workers: usize) -> Pool {
        Pool::new(workers).0
    }

    /// The owner's end of worker `index`'s run queue.
    pub fn ready(pool: &Pool, index: u32) -> Ready {
        pool.queue(index).owner()
    }

    /// A task that no set retains, with its first runnable.
    pub fn task(set: &Tasks) -> (Task, Runnable) {
        Task::new(pending::<()>(), set, Weak::new())
    }

    /// Push a new task's first runnable into `pool`, returning the task.
    pub fn push(pool: &Pool, set: &Tasks) -> Task {
        let (task, runnable) = task(set);
        assert!(pool.push(runnable).is_ok());
        task
    }

    /// Takes return a pair one at a time and in order. The share of the
    /// runnable queued before it stops at the pair, and a later push takes its
    /// ordinary share again once the pair is gone.
    #[test]
    fn test_take_returns_a_pair_one_at_a_time() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let older = push(&pool, &set);
        let (first, first_runnable) = task(&set);
        let (second, second_runnable) = task(&set);
        pool.inject_pair(first_runnable, second_runnable, None);
        let later = [push(&pool, &set), push(&pool, &set)];

        let mut ready = ready(&pool, 0);
        for task in [older, first, second] {
            let runnable = pool.take(&mut ready).unwrap();
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            assert!(ready.is_empty());
            runnable.discard();
            task.clear();
        }

        let first = pool.take(&mut ready).unwrap();
        let second = ready.pop().unwrap();
        for (runnable, task) in [first, second].into_iter().zip(later) {
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            runnable.discard();
            task.clear();
        }
    }

    /// A take preserves FIFO order and bounds its share, including the returned runnable.
    #[test]
    fn test_take_moves_a_bounded_share_of_the_global_queue() {
        for (workers, queued, taken) in [(4, 8, 3), (1, HALF + 2, HALF + 1)] {
            let pool = pool(workers);
            let set = Tasks::new(1);
            let tasks: Vec<Task> = (0..queued).map(|_| push(&pool, &set)).collect();

            let mut ready = ready(&pool, 0);
            let mut moved = vec![pool.take(&mut ready).unwrap()];
            while let Some(runnable) = ready.pop() {
                moved.push(runnable);
            }
            assert_eq!(moved.len(), taken);
            for (runnable, task) in moved.iter().zip(&tasks) {
                assert_eq!(task_of(runnable).as_ptr(), task.as_ptr());
            }

            for runnable in moved {
                runnable.discard();
            }
            pool.close();
            for task in tasks {
                task.clear();
            }
        }
    }

    /// Queue `count` new tasks' runnables in another worker's run queue
    /// `source`, and steal half of them into `into`, worker `index`'s empty
    /// run queue, which records them as its stolen range. Returns the tasks,
    /// oldest first.
    pub fn stage_stolen(
        pool: &Pool,
        set: &Tasks,
        source: &mut Ready,
        index: u32,
        into: &mut Ready,
        count: usize,
    ) -> Vec<Task> {
        let tasks: Vec<Task> = (0..count)
            .map(|_| {
                let (task, runnable) = task(set);
                queue(source, runnable);
                task
            })
            .collect();
        assert!(pool.queues.steal(index, 0, into));
        assert_eq!(into.stolen(), count / 2);
        tasks
    }

    /// Take from the global queue into `ready` and check that the take
    /// returns `first` and queues `queued` behind what `ready` held.
    fn take_expecting(pool: &Pool, ready: &mut Ready, first: &Task, queued: usize) {
        let before = ready.len();
        let runnable = pool.take(ready).unwrap();
        assert_eq!(task_of(&runnable).as_ptr(), first.as_ptr());
        assert_eq!(ready.len(), before + queued);
        runnable.discard();
    }

    /// An offer moves only the runnables a steal left, and takes share out
    /// the runnables queued before them, stop at them, return each alone, and
    /// share out the pushes after them again.
    #[test]
    fn test_take_returns_offered_runnables_one_at_a_time() {
        let pool = pool(3);
        let set = Tasks::new(1);
        let (mut zero, mut one, mut two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));
        let earlier: Vec<Task> = (0..2).map(|_| push(&pool, &set)).collect();
        let source = stage_stolen(&pool, &set, &mut one, 0, &mut zero, 6);
        let (pushed, runnable) = task(&set);
        queue(&mut zero, runnable);
        pool.offer(&mut zero, 0);
        assert_eq!(zero.len(), 1);
        let later: Vec<Task> = (0..4).map(|_| push(&pool, &set)).collect();

        // Nine over three workers make a share of four, which stops at the two
        // earlier runnables.
        take_expecting(&pool, &mut two, &earlier[0], 1);
        for task in &source[..3] {
            take_expecting(&pool, &mut two, task, 0);
        }

        // Four later runnables over three workers share two.
        take_expecting(&pool, &mut two, &later[0], 1);

        for ready in [&mut zero, &mut one, &mut two] {
            ready.discard();
        }
        pool.close();
        for task in earlier.into_iter().chain(source).chain(later) {
            task.clear();
        }
        pushed.clear();
    }

    /// A second offer while offered runnables remain extends their range over
    /// the pushes between the two, so a take returns each of those alone too.
    #[test]
    fn test_offer_extends_the_range_over_pushes_between_offers() {
        let pool = pool(3);
        let set = Tasks::new(1);
        let (mut zero, mut one, mut two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));
        let first = stage_stolen(&pool, &set, &mut one, 0, &mut zero, 2);
        pool.offer(&mut zero, 0);
        let between = push(&pool, &set);
        let mut more = stage_stolen(&pool, &set, &mut two, 0, &mut zero, 2);
        pool.offer(&mut zero, 0);
        let after: Vec<Task> = (0..4).map(|_| push(&pool, &set)).collect();

        // Each offered runnable and the push between them come alone, then
        // four over three workers share two.
        for task in [&first[0], &between, &more[0]] {
            take_expecting(&pool, &mut zero, task, 0);
        }
        take_expecting(&pool, &mut zero, &after[0], 1);

        for ready in [&mut zero, &mut one, &mut two] {
            ready.discard();
        }
        pool.close();
        more.extend(first);
        for task in more.into_iter().chain(after).chain([between]) {
            task.clear();
        }
    }

    /// An offer into a closed global queue discards the runnables it moves
    /// and wakes no worker.
    #[test]
    fn test_offer_into_a_closed_global_queue_discards_its_runnables() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let (mut zero, mut one) = (ready(&pool, 0), ready(&pool, 1));
        let tasks = stage_stolen(&pool, &set, &mut one, 0, &mut zero, 4);
        assert_eq!(refs(&tasks[0]), 2);
        pool.close();
        pool.offer(&mut zero, 0);
        assert!(zero.is_empty());
        assert!(!pool.has_global());
        for task in &tasks[..2] {
            assert_eq!(refs(task), 1);
        }
        one.discard();
        for task in tasks {
            task.clear();
        }
    }

    /// An offer leaves the stolen runnables a thief's claim holds to that thief
    /// and moves only the rest.
    #[test]
    fn test_offer_leaves_a_held_claim_to_its_thief() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let (mut zero, mut one) = (ready(&pool, 0), ready(&pool, 1));
        let tasks = stage_stolen(&pool, &set, &mut one, 0, &mut zero, 8);
        let claim = pool.queue(0).hold_claim(2);
        pool.offer(&mut zero, 0);
        assert!(zero.is_empty());

        // The claim keeps the two oldest, and the global queue gets the other
        // two, in order.
        let claimed = pool.queue(0).finish_claim(claim);
        for (runnable, task) in claimed.iter().zip(&tasks[..2]) {
            assert_eq!(task_of(runnable).as_ptr(), task.as_ptr());
        }
        for task in &tasks[2..4] {
            take_expecting(&pool, &mut one, task, 0);
        }
        assert!(!pool.has_global());

        for runnable in claimed {
            runnable.discard();
        }
        one.discard();
        pool.close();
        for task in tasks {
            task.clear();
        }
    }
    /// otherwise, and the global queue when the run queue is empty and the
    /// mirror is not. A forced pick of an empty global queue falls back to the
    /// run queue.
    #[test]
    fn test_shift_picks_the_global_queue_every_interval() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let (task, runnable) = task(&set);
            queue(&mut ready, runnable);
            tasks.push(task);
        }
        tasks.extend((0..2).map(|_| push(&pool, &set)));
        let mut shift = Shift::new(&pool, 3);

        // A last check in the future reads as no time elapsed, so pacing keeps
        // the interval however slowly this test runs.
        shift.checked = Some(Instant::now() + Duration::from_secs(3600));
        let mut pick = |ready: &mut Ready| {
            shift
                .next(ready)
                .map(|runnable| (task_of(&runnable).as_ptr(), runnable))
        };

        // Two local hits, then the forced pick takes the whole global queue
        // (one more than half of two runnables), polling the oldest and
        // queueing the other behind the last local runnable.
        let mut order = Vec::new();
        let mut taken = Vec::new();
        for _ in 0..5 {
            let (ptr, runnable) = pick(&mut ready).expect("a runnable is queued");
            order.push(ptr);
            taken.push(runnable);
        }
        let expected = [0, 1, 3, 2, 4].map(|at| tasks[at].as_ptr());
        assert_eq!(order, expected);

        // A forced pick of an empty global queue falls back to the run queue.
        let (local, runnable) = task(&set);
        queue(&mut ready, runnable);
        tasks.push(local);
        let (ptr, runnable) = pick(&mut ready).expect("the run queue is the fallback");
        assert_eq!(ptr, tasks[5].as_ptr());
        taken.push(runnable);

        // An ordinary miss reads the empty mirror.
        assert!(pick(&mut ready).is_none());

        // A miss with a nonzero mirror takes from the global queue.
        tasks.push(push(&pool, &set));
        let (ptr, runnable) = pick(&mut ready).expect("the push is taken");
        assert_eq!(ptr, tasks[6].as_ptr());
        taken.push(runnable);

        for runnable in taken {
            runnable.discard();
        }
        pool.close();
        for task in tasks {
            task.clear();
        }
    }

    /// Pacing scales the countdown so forced picks come about
    /// [`GLOBAL_CHECK`] apart: it shrinks at once after long polls, grows at
    /// most to twice the picks since the last reading, and stays between
    /// [`MIN_SPAN`] and the interval. An interval of [`MIN_SPAN`] or less is
    /// never paced.
    #[test]
    fn test_pace_scales_the_countdown_by_time() {
        let pool = pool(2);
        let mut shift = Shift::new(&pool, 31);

        // Each reading comes the given time after the last one.
        let start = Instant::now();
        let read = |shift: &mut Shift<'_>, micros| {
            shift.checked = Some(start);
            shift.pace_at(start + Duration::from_micros(micros));
            shift.span
        };

        // Thirty-one polls of 100 us cut the countdown to two picks.
        assert_eq!(read(&mut shift, 3_100), 2);

        // Two short picks double it, not more.
        assert_eq!(read(&mut shift, 20), 4);

        // Polls of 25 us give eight picks for 200 us.
        assert_eq!(read(&mut shift, 100), 8);

        // Short polls grow it back to the interval and no further.
        for expected in [16, 31, 31] {
            assert_eq!(read(&mut shift, 10), expected);
        }

        // After a cut, many short picks restore the interval at once.
        assert_eq!(read(&mut shift, 3_100), 2);
        shift.skipped = 60;
        assert_eq!(read(&mut shift, 10), 31);

        // The first reading only starts the measurement.
        let mut shift = Shift::new(&pool, 31);
        shift.pace_at(start);
        assert_eq!(shift.span, 31);
        assert_eq!(shift.checked, Some(start));

        // An interval of MIN_SPAN reads no clock: a reading would cut it.
        let mut shift = Shift::new(&pool, MIN_SPAN);
        shift.checked = Some(start - Duration::from_secs(1));
        shift.pace();
        assert_eq!(shift.span, MIN_SPAN);
        assert_eq!(shift.checked, Some(start - Duration::from_secs(1)));

        // Only a measured rate below the interval is paced.
        let mut shift = Shift::new(&pool, 31);
        assert!(!shift.pace_at(start));
        assert!(shift.pace_at(start + Duration::from_micros(3_100)));
        assert!(!shift.pace_at(start + Duration::from_micros(3_110)));
    }

    /// A forced pick that finds the global queue empty at the interval reads no
    /// clock and keeps the span, and the next reading paces by the picks of
    /// all the forced picks since the last one. An idle wait relaxes the span,
    /// and the next reading only restarts the measurement.
    #[test]
    fn test_pace_counts_the_picks_of_skipped_checks() {
        let pool = pool(2);
        let mut shift = Shift::new(&pool, 31);

        // Two forced picks find nothing: 62 picks counted, no reading.
        let start = Instant::now();
        shift.checked = Some(start);
        for _ in 0..62 {
            assert!(matches!(shift.step(|| None), Pick::Empty));
        }
        assert_eq!(shift.span, 31);
        assert_eq!(shift.skipped, 62);
        assert_eq!(shift.checked, Some(start));

        // The next reading counts them: 93 picks in 1.86 ms give ten for
        // 200 us, where the last span's 31 alone would give about three.
        shift.pace_at(start + Duration::from_micros(1_860));
        assert_eq!(shift.span, 10);
        assert_eq!(shift.skipped, 0);

        // An idle wait doubles the span toward the interval and restarts the
        // countdown from it, and the next reading keeps the span.
        shift.rest();
        assert_eq!((shift.span, shift.until_global), (20, 20));
        shift.pace();
        assert_eq!(shift.span, 20);
        assert!(shift.checked.is_some());
    }

    /// A span cut by long polls recovers while the global queue stays empty:
    /// once an interval of picks has passed since the last reading, a forced
    /// pick that finds nothing reads the clock, and short picks restore the
    /// interval. At the interval, such picks read no clock.
    #[test]
    fn test_cut_span_recovers_while_the_global_queue_is_empty() {
        let pool = pool(2);
        let mut shift = Shift::new(&pool, 31);

        // Long polls cut the span to two picks.
        let start = Instant::now();
        shift.checked = Some(start);
        shift.pace_at(start + Duration::from_micros(3_100));
        assert_eq!(shift.span, MIN_SPAN);
        shift.until_global = MIN_SPAN;

        // Short picks with nothing to take. A last reading in the future reads
        // as no time elapsed, however slowly this test runs.
        shift.checked = Some(Instant::now() + Duration::from_secs(3600));
        for _ in 0..64 {
            assert!(matches!(shift.step(|| None), Pick::Empty));
        }
        assert_eq!(shift.span, 31);

        // At the interval, a forced pick that finds nothing reads no clock.
        let checked = shift.checked;
        for _ in 0..62 {
            assert!(matches!(shift.step(|| None), Pick::Empty));
        }
        assert_eq!(shift.checked, checked);
    }

    /// An idle wait doubles a cut span toward the interval and restarts the
    /// countdown from it, so a worker idle between bursts returns to the
    /// interval.
    #[test]
    fn test_rest_relaxes_a_cut_span() {
        let pool = pool(2);
        let mut shift = Shift::new(&pool, 31);
        let start = Instant::now();
        shift.checked = Some(start);
        shift.pace_at(start + Duration::from_micros(3_100));
        assert_eq!(shift.span, MIN_SPAN);
        for span in [4, 8, 16, 31, 31] {
            shift.rest();
            assert_eq!((shift.span, shift.until_global), (span, span));
            assert_eq!(shift.checked, None);
        }
    }

    /// A global pick whose queue another worker empties before the take falls
    /// back to the run queue.
    #[test]
    fn test_global_pick_falls_back_to_the_run_queue() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut shift = Shift::new(&pool, 31);
        let (local, runnable) = task(&set);
        queue(&mut ready, runnable);
        let global = push(&pool, &set);

        // The run queue looks empty to this pick, and the mirror is nonzero.
        assert!(matches!(shift.step(|| None), Pick::Global { .. }));
        pool.pop().expect("the push is queued").discard();
        let runnable = shift
            .take_global(&mut ready, false)
            .expect("the run queue holds one");
        assert_eq!(task_of(&runnable).as_ptr(), local.as_ptr());
        runnable.discard();

        pool.close();
        local.clear();
        global.clear();
    }

    /// A worker idle between bursts does not lock into taking one runnable at
    /// a time: an idle wait relaxes a cut span toward the interval, and the
    /// first forced pick after it is unmeasured, so it takes a share.
    #[test]
    fn test_forced_take_after_an_idle_wait_takes_a_share() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut shift = Shift::new(&pool, 31);
        let mut tasks = Vec::new();

        // Long polls cut the span to two picks.
        let start = Instant::now();
        shift.checked = Some(start);
        assert!(shift.pace_at(start + Duration::from_micros(3_100)));

        // Bursts of eight, each after an idle wait and taken by a forced pick
        // with a lone runnable queued.
        for span in [4, 8, 16, 31, 31] {
            shift.rest();
            assert_eq!(shift.span, span);
            let (task, runnable) = task(&set);
            queue(&mut ready, runnable);
            tasks.push(task);
            tasks.extend((0..8).map(|_| push(&pool, &set)));
            shift.until_global = 1;
            let first = shift.next(&mut ready).expect("the burst is taken");

            // A share of five: one returned and four behind the lone runnable.
            assert_eq!(ready.len(), 5, "span {span}");
            first.discard();
            while let Some(runnable) = ready.pop() {
                runnable.discard();
            }
            while let Some(runnable) = pool.pop() {
                runnable.discard();
            }
        }

        pool.close();
        for task in tasks {
            task.clear();
        }
    }

    /// A forced pick while recent polls were long takes only the oldest global
    /// runnable if the run queue holds at most one runnable, and an even share
    /// otherwise. A forced pick after short polls keeps the even share.
    #[test]
    fn test_paced_take_behind_a_lone_runnable_takes_one() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut tasks = Vec::new();
        let mut taken = Vec::new();

        // Each case: runnables in the run queue, whether recent polls were
        // long, and how many the forced pick moves out of eight global ones.
        for (queued, long, moved) in [(1, true, 1), (0, true, 1), (2, true, 5), (1, false, 5)] {
            for _ in 0..queued {
                let (task, runnable) = task(&set);
                queue(&mut ready, runnable);
                tasks.push(task);
            }
            tasks.extend((0..8).map(|_| push(&pool, &set)));

            // The next pick is forced, after one interval of short or long
            // polls.
            let mut shift = Shift::new(&pool, 31);
            shift.until_global = 1;
            shift.checked =
                Some(Instant::now() - Duration::from_micros(if long { 3_100 } else { 10 }));
            taken.push(
                shift
                    .next(&mut ready)
                    .expect("the global queue is nonempty"),
            );
            assert_eq!(
                ready.len(),
                queued + moved - 1,
                "{queued} queued, long {long}"
            );

            while let Some(runnable) = ready.pop() {
                taken.push(runnable);
            }
            while let Some(runnable) = pool.pop() {
                taken.push(runnable);
            }
        }

        for runnable in taken {
            runnable.discard();
        }
        pool.close();
        for task in tasks {
            task.clear();
        }
    }

    /// A paced forced take that moved only one runnable is followed by one that
    /// moves a share, and a worker without peers always takes a share.
    #[test]
    fn test_paced_take_of_one_does_not_repeat() {
        // Workers, global runnables, and how many each of three paced forced
        // takes behind an empty run queue moves.
        for (workers, queued, moved) in [(2, 16, [1, 8, 1]), (1, 4, [4, 0, 0])] {
            let pool = pool(workers);
            let set = Tasks::new(1);
            let mut ready = ready(&pool, 0);
            let tasks: Vec<Task> = (0..queued).map(|_| push(&pool, &set)).collect();
            let mut shift = Shift::new(&pool, 31);
            for (take, expected) in moved.into_iter().enumerate() {
                // The next pick is forced, after one interval of long polls.
                shift.until_global = 1;
                shift.checked = Some(Instant::now() - Duration::from_micros(3_100));
                let runnable = shift.next(&mut ready);
                let mut count = 0;
                for runnable in runnable.into_iter().chain(iter::from_fn(|| ready.pop())) {
                    runnable.discard();
                    count += 1;
                }
                assert_eq!(count, expected, "{workers} workers, take {take}");
            }
            pool.close();
            for task in tasks {
                task.clear();
            }
        }
    }

    /// A take of one keeps the offered range in place: after it takes the
    /// runnable queued before a pair and then the pair's first, a take returns
    /// the pair's second alone, and the pushes after the pair get their
    /// ordinary share.
    #[test]
    fn test_take_one_keeps_the_offered_range() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let older = push(&pool, &set);
        let (first, first_runnable) = task(&set);
        let (second, second_runnable) = task(&set);
        pool.inject_pair(first_runnable, second_runnable, None);
        let later = [push(&pool, &set), push(&pool, &set)];

        let mut ready = ready(&pool, 0);
        for task in [&older, &first] {
            let runnable = pool.take_one().unwrap();
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            runnable.discard();
        }
        take_expecting(&pool, &mut ready, &second, 0);
        take_expecting(&pool, &mut ready, &later[0], 1);
        ready.pop().unwrap().discard();

        for task in [older, first, second].into_iter().chain(later) {
            task.clear();
        }
    }

    /// A take queues runnables only in the run queue's oldest half, besides the
    /// one it returns, so an overflow cannot export what a take queued before
    /// it is polled. A run queue already half full gets none, and a take into
    /// it returns one runnable.
    #[test]
    fn test_take_fills_the_run_queue_at_most_to_half() {
        for held in [0, 100, HALF - 1, HALF, 200, CAPACITY - 1] {
            let pool = pool(1);
            let set = Tasks::new(1);
            let mut ready = ready(&pool, 0);
            let mut tasks = Vec::new();

            for _ in 0..held {
                let (task, runnable) = task(&set);
                queue(&mut ready, runnable);
                tasks.push(task);
            }
            tasks.extend((0..300).map(|_| push(&pool, &set)));

            let first = pool.take(&mut ready).unwrap();
            let moved = ready.len() - held + 1;
            assert_eq!(
                moved,
                HALF.saturating_sub(held) + 1,
                "a take into a run queue holding {held} must fill it to half and return one more"
            );

            first.discard();
            ready.discard();
            while let Some(runnable) = pool.pop() {
                runnable.discard();
            }
            for task in tasks {
                task.clear();
            }
        }
    }

    /// A take counts the slots a thief's claim holds as full, since the thief
    /// reads them after the owner has popped past them. While a claim of half
    /// the run queue is held on an otherwise empty one, a take returns one
    /// runnable and queues none. Once the claim is released, a take queues its
    /// share again.
    #[test]
    fn test_take_leaves_the_slots_of_a_held_claim_alone() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut tasks = Vec::new();
        for _ in 0..CAPACITY {
            let (task, runnable) = task(&set);
            queue(&mut ready, runnable);
            tasks.push(task);
        }
        let claim = pool.queue(0).hold_claim(HALF as u32);
        while let Some(runnable) = ready.pop() {
            runnable.discard();
        }
        assert_eq!(ready.room(), 0);
        tasks.extend((0..200).map(|_| push(&pool, &set)));

        pool.take(&mut ready).unwrap().discard();
        assert!(ready.is_empty());

        // Released, the claim's slots are free again, and a take queues the
        // rest of an even split of the 199 left.
        for runnable in pool.queue(0).finish_claim(claim) {
            runnable.discard();
        }
        pool.take(&mut ready).unwrap().discard();
        assert_eq!(ready.len() + 1, 199 / 2 + 1);

        ready.discard();
        while let Some(runnable) = pool.pop() {
            runnable.discard();
        }
        for task in tasks {
            task.clear();
        }
    }

    /// Closing releases queued references and refuses later pushes without consuming them.
    #[test]
    fn test_closed_queue_refuses_pushes_and_discards_its_runnables() {
        let pool = pool(1);
        let set = Tasks::new(1);
        let queued = push(&pool, &set);
        assert_eq!(refs(&queued), 2);

        pool.close();
        assert!(!pool.has_global());
        assert_eq!(refs(&queued), 1);

        let (late, runnable) = task(&set);
        pool.push(runnable).unwrap_err().discard();
        assert_eq!(refs(&late), 1);
        queued.clear();
        late.clear();
    }

    /// A push into a full run queue keeps its oldest half and moves the newest
    /// half, then the new runnable, into the global queue in that order. Once
    /// the queue has closed, that batch is discarded.
    #[test]
    fn test_full_run_queue_moves_its_newest_half_to_the_global_queue() {
        let pool = pool(1);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut tasks = Vec::new();
        for _ in 0..=CAPACITY {
            let (task, runnable) = task(&set);
            pool.enqueue(&mut ready, 0, runnable);
            tasks.push(task);
        }
        assert_eq!(ready.len(), HALF);
        for task in &tasks[..HALF] {
            let runnable = ready.pop().unwrap();
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            runnable.discard();
        }
        for task in &tasks[HALF..] {
            let runnable = pool.pop().unwrap();
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            runnable.discard();
        }
        assert!(pool.pop().is_none());

        // The closed queue refuses the batch, whose runnables are discarded.
        pool.close();
        for _ in 0..=CAPACITY {
            let (task, runnable) = task(&set);
            pool.enqueue(&mut ready, 0, runnable);
            tasks.push(task);
        }
        assert_eq!(ready.len(), HALF);
        for task in &tasks[tasks.len() - HALF - 1..] {
            assert_eq!(refs(task), 1);
        }
        ready.discard();
        for task in tasks {
            task.clear();
        }
    }

    /// A push into a full run queue while a thief holds a claim on its oldest
    /// half moves only the new runnable into the global queue, and the run
    /// queue keeps the rest. Once the queue has closed, that runnable is
    /// discarded.
    #[test]
    fn test_full_run_queue_under_a_claim_moves_only_the_new_runnable() {
        for open in [true, false] {
            let pool = pool(2);
            let set = Tasks::new(1);
            let mut ready = ready(&pool, 0);
            let mut tasks = Vec::new();
            for _ in 0..CAPACITY {
                let (task, runnable) = task(&set);
                queue(&mut ready, runnable);
                tasks.push(task);
            }
            let claim = pool.queue(0).hold_claim(HALF as u32);
            if !open {
                pool.close();
            }

            let (pushed, runnable) = task(&set);
            pool.enqueue(&mut ready, 0, runnable);
            assert_eq!(ready.len(), CAPACITY - HALF);
            if open {
                let runnable = pool.pop().unwrap();
                assert_eq!(task_of(&runnable).as_ptr(), pushed.as_ptr());
                runnable.discard();
            } else {
                assert_eq!(refs(&pushed), 1);
            }
            assert!(pool.pop().is_none());

            for runnable in pool.queue(0).finish_claim(claim) {
                runnable.discard();
            }
            ready.discard();
            tasks.push(pushed);
            for task in tasks {
                task.clear();
            }
        }
    }

    /// A search steals half of another worker's backlog, rounded down, and
    /// leaves a lone runnable that a wake queued with its worker.
    #[test]
    fn test_search_steals_half_of_another_run_queue() {
        let pool = pool(3);
        let set = Tasks::new(1);
        let (mut zero, mut one, mut two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let (task, runnable) = task(&set);
            queue(&mut two, runnable);
            tasks.push(task);
        }

        let mut searcher = Searcher::new(&pool, 0);
        assert!(searcher.search(&mut zero));

        for task in &tasks[..2] {
            let runnable = zero.pop().unwrap();
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            runnable.discard();
        }

        assert!(zero.is_empty());
        assert_eq!(two.len(), 3);

        // Of the three left, a second search takes one, a third takes one of
        // the two after it, and the lone runnable after those stays.
        let mut other = Searcher::new(&pool, 1);
        for task in &tasks[2..4] {
            assert!(other.search(&mut one));
            let runnable = one.pop().unwrap();
            assert!(one.is_empty());
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            runnable.discard();
        }

        assert!(!other.search(&mut one));
        assert_eq!(two.len(), 1);
        searcher.leave_search();
        other.leave_search();
        two.discard();

        for task in tasks {
            task.clear();
        }
    }

    /// A pool of one worker builds its run queue exclusive, which refuses
    /// thieves, and a larger pool builds shared ones.
    #[test]
    fn test_only_a_one_worker_pool_has_an_exclusive_run_queue() {
        for (workers, exclusive) in [(1, true), (2, false)] {
            let pool = pool(workers);
            let set = Tasks::new(1);
            let mut ready = ready(&pool, 0);
            let mut tasks = Vec::new();
            for _ in 0..2 {
                let (task, runnable) = task(&set);
                queue(&mut ready, runnable);
                tasks.push(task);
            }
            let thief = LocalQueue::shared();
            let mut into = thief.owner();
            let stolen = catch_unwind(AssertUnwindSafe(|| pool.queue(0).steal_into(&mut into)));
            assert_eq!(stolen.is_err(), exclusive);
            ready.discard();
            into.discard();
            for task in tasks {
                task.clear();
            }
        }
    }

    /// A rescue compares its own worker's count of time with every peer's
    /// bound, so all of a pool's timers count from one origin.
    #[test]
    fn test_pool_timers_share_one_origin() {
        let pool = pool(3);
        let origin = pool.timers()[0].origin();

        assert!(origin.is_some());

        for timers in pool.timers() {
            assert_eq!(timers.origin(), origin);
        }
    }

    /// Stopping wakes each non-runner root once, including across repeated calls.
    #[test]
    fn test_stop_wakes_every_other_root_once() {
        let pool = pool(3);
        assert!(!pool.is_stopped());
        pool.stop();
        pool.stop();
        assert!(pool.is_stopped());

        assert_eq!(notifications(&pool.mailbox(0).unparker), 0);
        for index in 1..3 {
            let mut messages = Vec::new();
            assert!(pool.mailbox(index).take(&mut messages));
            assert!(matches!(messages.as_slice(), [Message::WakeRoot]));
        }
    }

    /// Close releases the first wait, and only the last finish releases the barrier.
    #[test]
    fn test_workers_wait_for_the_close_and_for_every_finish() {
        let pool = Arc::new(pool(2));
        pool.enter();
        pool.enter();
        let (progress, observed) = mpsc::channel();
        let other = thread::spawn({
            let pool = pool.clone();
            move || {
                pool.wait_closed();
                progress.send("closed").unwrap();
                pool.finish();
                progress.send("finished").unwrap();
            }
        });

        assert!(observed.recv_timeout(BLOCKED).is_err());
        pool.close();
        assert_eq!(observed.recv_timeout(TEST_TIMEOUT).unwrap(), "closed");

        // The other worker waits until this one finishes too.
        assert!(observed.recv_timeout(BLOCKED).is_err());
        pool.finish();
        assert_eq!(observed.recv_timeout(TEST_TIMEOUT).unwrap(), "finished");
        other.join().unwrap();
    }

    /// A look reports a lone runnable that a spawn queued as stealable, and a
    /// steal takes it, through the run queue's mark for the newest spawned
    /// count.
    ///
    /// One that a wake queued alone is neither reported nor taken, and neither
    /// is the stolen one, which the steal queued unmarked.
    #[test]
    fn test_has_stealable_takes_only_a_spawned_lone_runnable() {
        let pool = pool(3);
        let set = Tasks::new(1);
        let (mut zero, mut one, mut two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));

        // Spawned alone: stealable and stolen, but not stolen again.
        let (spawned, runnable) = task(&set);
        pool.enqueue_spawned(&mut zero, 0, runnable);
        assert!(pool.has_stealable(1));
        assert!(pool.steal(1, 0, &mut one));
        assert!(!pool.has_stealable(2));
        assert!(!pool.steal(2, 0, &mut two));
        let stolen = one.pop().expect("the lone runnable is stolen");
        assert_eq!(task_of(&stolen).as_ptr(), spawned.as_ptr());
        stolen.discard();

        // Woken alone at the next count: neither reported nor stolen.
        let (woken, runnable) = task(&set);
        pool.enqueue(&mut zero, 0, runnable);
        assert!(!pool.has_stealable(1));
        assert!(!pool.steal(1, 0, &mut one));
        zero.pop().unwrap().discard();

        for task in [spawned, woken] {
            task.clear();
        }
    }
}
