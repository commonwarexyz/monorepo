//! The pool's queues: the global queue, which any worker takes from, and the
//! shared ends of the workers' run queues, which other workers steal from.
//!
//! [`Global`] owns the queue and the atomic mirror of its length. Its methods
//! store the mirror under the queue's lock. After a successful push, the
//! [pool](super::pool) calls
//! [`Idle::notify_global`](super::idle::Idle::notify_global), or
//! [`Idle::notify_global_n`](super::idle::Idle::notify_global_n) for a pair,
//! which fences before looking for a published worker to wake. The pool
//! discards what a closed queue refuses or a close takes. See the pool's Global
//! queue section for the protocol.
//!
//! [`Queues`] holds the global queue with the shared end of every worker's run
//! queue, a [`LocalQueue`]. Each worker takes the owner's end of its own, its
//! [`Ready`], when it starts, and only it pushes and pops there. The other
//! workers steal through the shared ends ([`Queues::steal`]), and a parking
//! worker's last look asks [`Queues::has_stealable`]. A thief first leaves a
//! lone marked runnable to its owner for a [`GRACE`], unless its [`Patience`]
//! says that owners are busy. A pool of one worker gets an exclusive run queue,
//! since it has no thief. [`HALF`] is what an overflow keeps and what a take
//! may fill a run queue to.

use super::{
    queue::{self, CAPACITY, Lone, Offer},
    task::Runnable,
};
use crossbeam_utils::CachePadded;
use std::{
    collections::VecDeque,
    hint, mem,
    time::{Duration, Instant},
};

cfg_if::cfg_if! {
    if #[cfg(feature = "loom")] {
        use loom::sync::{
            Mutex, MutexGuard,
            atomic::{AtomicUsize, Ordering},
        };
    } else {
        use commonware_utils::sync::{Mutex, MutexGuard};
        use std::sync::atomic::{AtomicUsize, Ordering};
    }
}

/// Half a run queue: what an overflow keeps and what a take may fill one to.
pub const HALF: usize = CAPACITY / 2;

/// Time a thief leaves a lone marked runnable to its owner before it takes it.
/// Longer than the rest of a poll that only wakes a task and returns, and short
/// next to the cost of waking a parked worker.
const GRACE: Duration = Duration::from_micros(1);

/// Lone marked runnables a thief then takes at once after one outlasted its
/// grace, so workers whose polls go on after a wake rarely pay for it.
const EAGER: u32 = 64;

/// Scans that wait a grace even if they meet nothing, after one whose grace no
/// lone marked runnable outlasted. Its owner is then often in a poll that wakes
/// another, and that wake would claim a worker if the thief had given up.
const EXPECT: u32 = 8;

/// A pool worker's run queue as the pool holds it: the shared end that the
/// other workers steal through. The worker takes its [`queue::Owner`] when it
/// starts.
pub type LocalQueue = queue::Queue<Runnable>;

/// One pool worker's run queue, the [`queue::Owner`] of a bounded
/// [`LocalQueue`] in the pool. Only that worker pushes into it and pops from
/// it, and the pool's other workers steal from it.
pub type Ready = queue::Owner<Runnable>;

impl Ready {
    /// Discard every unclaimed runnable at teardown. One under a thief's claim
    /// is left to the thief.
    ///
    /// The task set is closed, so teardown clears each runnable's task or
    /// already has. Releasing these references runs no user code.
    pub fn discard(&mut self) {
        while let Some(runnable) = self.pop() {
            runnable.discard();
        }
    }
}

/// The global queue's contents, guarded by the pool-wide lock.
struct State {
    /// Whether pushes are still accepted. Shutdown clears it, after which a
    /// push hands its runnables back to the caller.
    open: bool,
    /// Runnables waiting for any worker, oldest first.
    runnables: VecDeque<Runnable>,
    /// How many of the oldest runnables are left of a pair pushed into the
    /// empty queue ([`Global::push_pair`]), which takes move one at a time.
    pair: usize,
}

/// The pool's global queue and the mirror of its length, each padded to a cache
/// line of its own, so readers of the mirror do not contend with the lock.
pub struct Global {
    /// The global queue's length, stored under its lock and read without it.
    len: CachePadded<AtomicUsize>,
    /// The global queue.
    state: CachePadded<Mutex<State>>,
}

// On the native 64-bit targets, the mirror and the lock sit on separate cache
// lines.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_pointer_width = "64",
    not(feature = "loom")
))]
const _: () = assert!(mem::offset_of!(Global, len).abs_diff(mem::offset_of!(Global, state)) >= 128);

impl Global {
    /// An open, empty global queue.
    // Loom's atomics have no const constructor.
    #[allow(clippy::missing_const_for_fn)]
    pub fn new() -> Self {
        Self {
            len: CachePadded::new(AtomicUsize::new(0)),
            state: CachePadded::new(Mutex::new(State {
                open: true,
                runnables: VecDeque::new(),
                pair: 0,
            })),
        }
    }

    /// Lock the global queue.
    fn lock(&self) -> MutexGuard<'_, State> {
        // Loom's mutex reports poisoning, the standard build's does not.
        cfg_if::cfg_if! {
            if #[cfg(feature = "loom")] {
                let queue = self.state.lock().unwrap();
            } else {
                let queue = self.state.lock();
            }
        }
        queue
    }

    /// Whether the mirrored length is zero, read without the lock.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len.load(Ordering::Acquire) == 0
    }

    /// Append `runnables` under one lock and store the new length before
    /// unlocking. Once the queue has closed, returns them untouched for the
    /// caller to discard after the lock is released.
    pub fn push<I: Iterator<Item = Runnable>>(&self, runnables: I) -> Result<(), I> {
        let mut queue = self.lock();
        if !queue.open {
            return Err(runnables);
        }
        queue.runnables.extend(runnables);

        // Under the lock, so the mirror's stores follow the queue's own
        // order.
        self.len.store(queue.runnables.len(), Ordering::Release);
        Ok(())
    }

    /// Append a spawn's runnable, `second`, behind the lone runnable it took
    /// back from its worker's run queue, `first`, as [`Self::push`] does. If
    /// the queue was empty, takes return them one at a time, so a worker that
    /// takes the first does not queue the second behind it, and two workers can
    /// run them. Behind other runnables they join the queue as any push does.
    pub fn push_pair(&self, first: Runnable, second: Runnable) -> Result<(), [Runnable; 2]> {
        let mut queue = self.lock();
        if !queue.open {
            return Err([first, second]);
        }
        if queue.runnables.is_empty() {
            queue.pair = 2;
        }
        queue.runnables.extend([first, second]);

        // Under the lock, as a push stores it.
        self.len.store(queue.runnables.len(), Ordering::Release);
        Ok(())
    }

    /// Take a share of the queue: one runnable more than an even split between
    /// the pool's workers, whose number `workers` returns. Returns the oldest
    /// and queues the rest in `ready`, no more than it has room for and no more
    /// than would fill it to half, so a take into a run queue already half full
    /// returns only the oldest. `workers` is called only once the queue is
    /// locked, so the empty path reads nothing but the mirror.
    ///
    /// The caller owns `ready` for a worker in this pool and must poll or
    /// discard the returned runnable. Returns `None` if the mirrored length
    /// is zero or another take or the close has emptied the queue before it
    /// is locked.
    #[must_use]
    pub fn take(&self, ready: &mut Ready, workers: impl FnOnce() -> usize) -> Option<Runnable> {
        // The queue is usually empty, so the mirrored length answers that
        // without the lock.
        if self.is_empty() {
            return None;
        }
        let mut queue = self.lock();

        // One more than an even split, so a lone runnable still moves and a
        // burst spreads over the workers that look, but one at a time from a
        // pair pushed into the empty queue. Another take may have emptied the
        // queue since the check above, so the share never exceeds what is left.
        let len = queue.runnables.len();
        let share = if queue.pair > 0 {
            queue.pair -= 1;
            1
        } else {
            (len / workers() + 1).min(len)
        };

        // The caller polls the first runnable next, and the run queue takes the
        // rest. Filling at most its oldest half keeps every taken runnable out
        // of the half an overflow exports and bounds the work under the lock.
        // The room read here only grows before the pushes below.
        let admitted = ready.room().min(HALF.saturating_sub(ready.len()));
        let count = share.min(admitted + 1);

        // The rest join the tail of the run queue, behind the work already
        // there, published with one tail store before the length below, so a
        // worker that reads that length also sees them.
        let mut taken = queue.runnables.drain(..count);
        let first = taken.next();
        ready.push_batch(taken);

        // Store the new length before unlocking, so the mirror's stores follow
        // the queue's own order and a stale length never overwrites a newer
        // one.
        self.len.store(queue.runnables.len(), Ordering::Release);
        first
    }

    /// Refuse later pushes, store a zero length, and return what is queued, all
    /// under one lock, so every runnable is either returned here or handed back
    /// to its pusher.
    pub fn close(&self) -> VecDeque<Runnable> {
        let mut queue = self.lock();
        queue.open = false;
        queue.pair = 0;
        self.len.store(0, Ordering::Release);
        mem::take(&mut queue.runnables)
    }
}

/// One thief's record of whether owners soon poll the lone runnables they
/// queue.
///
/// Two tasks that wake each other and return at once would otherwise move to a
/// spinning thief on every wake, though their owner polls the wakee within a
/// fraction of the time the move takes. A scan therefore gives the lone marked
/// runnables it meets one [`GRACE`] together, however many owners queued them,
/// and takes the first that outlasts it. That one belongs to a busy owner, and
/// the next [`EAGER`] are taken at once. If none outlasts it, the next scans
/// expect more of them ([`EXPECT`]).
#[derive(Default)]
pub struct Patience {
    /// Lone marked runnables left to take without a grace.
    eager: u32,
    /// Scans left that wait a grace even if they meet nothing.
    expect: u32,
    /// The victims whose lone marked runnable waits out the scan's grace. Empty
    /// between scans.
    waiting: Vec<(usize, Lone)>,
}

impl Patience {
    /// Forget that an owner was busy, so the next lone marked runnable gets a
    /// grace, and that owners were active, so the next scan that meets nothing
    /// waits for nothing.
    pub const fn reset(&mut self) {
        self.eager = 0;
        self.calm();
    }

    /// Forget that owners were active, so the next scan that meets nothing
    /// waits for nothing. Each search that ends, and each searcher that another
    /// watches, starts from no expectation.
    pub const fn calm(&mut self) {
        self.expect = 0;
    }
}

/// How one scan of the run queues ended, from [`Queues::steal`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scan {
    /// It moved a runnable into the thief's run queue.
    Stole,
    /// It took nothing after a grace, which it waited because it met lone
    /// marked runnables or only expected one. Each it met was gone by then, or
    /// the thief's run queue had no room for it. A runnable is gone once its
    /// owner polls it, another thief takes it, or an export or an overflow
    /// moves it to the global queue.
    Deferred,
    /// It took nothing and waited for nothing.
    Nothing,
}

/// Spin for [`GRACE`]. The queues are not read meanwhile, so their cache lines
/// stay with their owners. Loom models no time, so its builds do not wait.
fn grace() {
    #[cfg(test)]
    super::idle::tests::at_wake_point(super::idle::tests::WakePoint::Grace);

    let start = Instant::now();
    while cfg!(not(feature = "loom")) && start.elapsed() < GRACE {
        hint::spin_loop();
    }
}

/// The global queue and the shared end of every pool worker's run queue.
pub struct Queues {
    /// The global queue and the mirror of its length.
    global: Global,
    /// The shared end of every pool worker's run queue, indexed by worker.
    /// Each worker takes its owner when it starts.
    locals: Box<[LocalQueue]>,
}

impl Queues {
    /// An open, empty global queue and an empty run queue for each of `workers`
    /// workers.
    pub fn new(workers: usize) -> Self {
        // A worker reads another's run queue only to steal from it, and a pool
        // of one worker has no other worker, so its run queue is exclusive.
        let queue = || {
            if workers == 1 {
                LocalQueue::exclusive()
            } else {
                LocalQueue::shared()
            }
        };

        Self {
            global: Global::new(),
            locals: (0..workers).map(|_| queue()).collect(),
        }
    }

    /// The global queue.
    #[inline]
    pub const fn global(&self) -> &Global {
        &self.global
    }

    /// Shared end of worker `index`'s run queue. Panics if the index is outside
    /// the pool.
    #[inline]
    pub fn local(&self, index: u32) -> &LocalQueue {
        &self.locals[index as usize]
    }

    /// Scan every run queue but worker `index`'s once, from `start`, and steal
    /// half of the first backlog found into `ready`. The caller holds a search
    /// count and supplies worker `index`'s empty run queue, with `start` inside
    /// the pool. A pending claim can leave insufficient room even in an empty
    /// destination.
    ///
    /// A lone runnable is taken only if its push marked it, and `patience`, the
    /// caller's own, may leave it to its owner first. From the first one left
    /// on, the scan only notes what it meets. It then waits one [`GRACE`] and
    /// takes the first lone runnable still queued, or else the first backlog it
    /// noted. So a backlog waits at most one grace, and one that never runs dry
    /// cannot keep the thief from a lone runnable. The caller's search count
    /// covers everything met, and its next look sees what is left.
    #[inline]
    pub fn steal(
        &self,
        index: u32,
        start: usize,
        patience: &mut Patience,
        ready: &mut Ready,
    ) -> Scan {
        let workers = self.locals.len();
        let victims = (0..workers)
            .map(|offset| (start + offset) % workers)
            .filter(|&victim| victim != index as usize);

        // A steal, or a scan that waits for nothing, ends the expectation.
        let expected = mem::take(&mut patience.expect);
        let mut backlog = None;
        for victim in victims {
            let queue = &self.locals[victim];
            let offer = queue.offer();
            match offer {
                Offer::Nothing => continue,
                Offer::Lone(lone) if patience.eager == 0 => {
                    patience.waiting.push((victim, lone));
                    continue;
                }
                Offer::Lone(_) => {}
                Offer::Backlog if patience.waiting.is_empty() => {}
                Offer::Backlog => {
                    backlog.get_or_insert(victim);
                    continue;
                }
            }
            if queue.steal(offer, ready) > 0 {
                // Only a lone runnable taken spends the budget.
                if matches!(offer, Offer::Lone(_)) {
                    patience.eager -= 1;
                }
                return Scan::Stole;
            }
        }

        let expect = if !patience.waiting.is_empty() {
            EXPECT
        } else if expected > 0 {
            expected - 1
        } else {
            return Scan::Nothing;
        };

        grace();
        for (victim, lone) in patience.waiting.drain(..) {
            if self.locals[victim].steal(Offer::Lone(lone), ready) > 0 {
                patience.eager = EAGER;
                return Scan::Stole;
            }
        }
        if let Some(victim) = backlog
            && self.locals[victim].steal(Offer::Backlog, ready) > 0
        {
            return Scan::Stole;
        }
        patience.expect = expect;
        Scan::Deferred
    }

    /// Whether the global queue's mirror is nonzero, or any run queue holds an
    /// unclaimed backlog that a steal would take from. Reads the mirror first,
    /// so a caller that sees the length a take left also sees the share that
    /// take queued. The answer is a snapshot, as with [`Self::has_stealable`].
    pub fn has_work(&self) -> bool {
        !self.global.is_empty() || self.locals.iter().any(LocalQueue::is_stealable)
    }

    /// Whether a run queue other than worker `index`'s holds an unclaimed
    /// backlog that a steal would take from. The answer is a snapshot, and
    /// another worker can pop or claim the backlog before a later steal.
    #[inline]
    pub fn has_stealable(&self, index: u32) -> bool {
        self.locals
            .iter()
            .enumerate()
            .any(|(other, queue)| other != index as usize && queue.is_stealable())
    }
}

/// Test-only access to the global queue.
#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::iouring::sched::{
        idle::tests::{clear_wake_hooks, in_every_grace},
        pool::tests::task,
        task::Task,
        tasks::Tasks,
    };
    use std::{cell::RefCell, rc::Rc};

    impl Global {
        /// Take the oldest runnable.
        pub fn pop(&self) -> Option<Runnable> {
            if self.is_empty() {
                return None;
            }
            let mut queue = self.lock();
            let runnable = queue.runnables.pop_front();
            queue.pair = queue.pair.saturating_sub(usize::from(runnable.is_some()));
            self.len.store(queue.runnables.len(), Ordering::Release);
            runnable
        }

        /// Whether the queue has closed.
        pub fn is_closed(&self) -> bool {
            !self.lock().open
        }
    }

    /// Queues of a few owners and one thief, the last worker, with every
    /// runnable's task.
    struct Field {
        /// The pool's queues.
        queues: Queues,
        /// The owners' ends, in worker order, shared with what runs during a
        /// grace.
        owners: Vec<Rc<RefCell<Ready>>>,
        /// The thief's end.
        thief: Ready,
        /// The thief's record.
        patience: Patience,
        /// The set the tasks belong to.
        set: Tasks,
        /// Every task queued.
        tasks: Vec<Task>,
    }

    impl Field {
        /// `owners` owners and a thief, with nothing queued.
        fn new(owners: usize) -> Self {
            let queues = Queues::new(owners + 1);
            let end = |index| queues.local(index as u32).owner();
            Self {
                owners: (0..owners).map(|i| Rc::new(RefCell::new(end(i)))).collect(),
                thief: end(owners),
                queues,
                patience: Patience::default(),
                set: Tasks::new(1),
                tasks: Vec::new(),
            }
        }

        /// Queue `count` new tasks' runnables with `owner`, marked.
        fn push(&mut self, owner: usize, count: usize) {
            for _ in 0..count {
                let (task, runnable) = task(&self.set);
                self.tasks.push(task);
                push(&self.owners[owner], runnable);
            }
        }

        /// Scan once from worker zero, running `during` in each grace. Returns
        /// how the scan ended and the number of graces, and discards what it
        /// took.
        fn scan(&mut self, during: impl Fn() + 'static) -> (Scan, usize) {
            let graces = in_every_grace(during);
            let thief = self.owners.len() as u32;
            let scan = self
                .queues
                .steal(thief, 0, &mut self.patience, &mut self.thief);
            clear_wake_hooks();
            assert_eq!(scan == Scan::Stole, !self.thief.is_empty());
            self.thief.discard();
            (scan, graces.get())
        }

        /// Runnables left with each owner.
        fn left(&self) -> Vec<usize> {
            self.owners
                .iter()
                .map(|owner| owner.borrow().len())
                .collect()
        }
    }

    impl Drop for Field {
        fn drop(&mut self) {
            for owner in &self.owners {
                owner.borrow_mut().discard();
            }
            for task in self.tasks.drain(..) {
                task.clear();
            }
        }
    }

    /// Push `runnable` into `owner`, marked.
    fn push(owner: &RefCell<Ready>, runnable: Runnable) {
        assert!(matches!(
            owner.borrow_mut().push_marked(runnable),
            queue::Push::Pushed(_)
        ));
    }

    /// Replace `owner`'s lone runnable, as a poll that wakes another task does.
    fn replace(owner: &RefCell<Ready>) {
        let runnable = owner.borrow_mut().pop().unwrap();
        push(owner, runnable);
    }

    /// A thief leaves a lone marked runnable whose owner replaces it during the
    /// grace, and waits as long in the next [`EXPECT`] scans even if they meet
    /// nothing. A runnable that outlasts its grace is taken, and so are the
    /// next [`EAGER`] without one, after which the thief waits again.
    #[test]
    fn test_patience_follows_the_owner() {
        let mut field = Field::new(1);

        // An empty queue gets no grace.
        assert_eq!(field.scan(|| {}), (Scan::Nothing, 0));

        // The owner polls each runnable and wakes another meanwhile.
        field.push(0, 1);
        for _ in 0..2 {
            let owner = field.owners[0].clone();
            assert_eq!(field.scan(move || replace(&owner)), (Scan::Deferred, 1));
        }

        // It is then expected to wake more for a while.
        field.owners[0].borrow_mut().discard();
        for _ in 0..EXPECT {
            assert_eq!(field.scan(|| {}), (Scan::Deferred, 1));
        }
        assert_eq!(field.scan(|| {}), (Scan::Nothing, 0));

        // A steal ends that sooner.
        field.push(0, 1);
        let owner = field.owners[0].clone();
        assert_eq!(field.scan(move || replace(&owner)), (Scan::Deferred, 1));
        field.push(0, 1);
        assert_eq!(field.scan(|| {}), (Scan::Stole, 0));
        field.owners[0].borrow_mut().discard();
        assert_eq!(field.scan(|| {}), (Scan::Nothing, 0));

        // A busy owner leaves its runnable queued.
        field.push(0, 1);
        let mut waits = Vec::new();
        for scan in 0..EAGER + 2 {
            let (ended, graces) = field.scan(|| {});
            assert_eq!(ended, Scan::Stole);
            if graces > 0 {
                waits.push(scan);
            }
            field.push(0, 1);
        }
        assert_eq!(waits, [0, EAGER + 1]);
    }

    /// A scan takes a backlog it meets before any lone marked runnable at once.
    /// One it meets later waits for the one grace the lone runnables share,
    /// and is taken only if their owners moved them all.
    #[test]
    fn test_scan_keeps_its_order_past_lone_runnables() {
        let mut field = Field::new(3);
        field.push(0, 2);
        field.push(1, 1);
        assert_eq!(field.scan(|| {}), (Scan::Stole, 0));
        assert_eq!(field.left(), [1, 1, 0]);

        // Worker one's backlog comes between two lone runnables, and only
        // worker zero replaces its own.
        field.push(1, 1);
        field.push(2, 1);
        let owner = field.owners[0].clone();
        assert_eq!(field.scan(move || replace(&owner)), (Scan::Stole, 1));
        assert_eq!(field.left(), [1, 2, 0]);

        // With worker two's gone, the backlog is what is left to take. It says
        // nothing about its owner, so the next lone runnable waits as well.
        field.patience.reset();
        let owner = field.owners[0].clone();
        assert_eq!(field.scan(move || replace(&owner)), (Scan::Stole, 1));
        assert_eq!(field.left(), [1, 1, 0]);
        assert_eq!(field.scan(|| {}), (Scan::Stole, 1));
        assert_eq!(field.left(), [0, 1, 0]);
    }
}
