
import sys
R='/workspace/rebuild/arms/runtime/src/iouring/'
def edit(path, pairs):
    s=open(R+path).read()
    for old,new in pairs:
        n=s.count(old)
        if n!=1: sys.exit(f"{path}: expected 1 got {n} for {old[:90]!r}")
        s=s.replace(old,new)
    open(R+path,'w').write(s)

edit('sched/queues.rs',[
('''    /// Refuse later pushes, store a zero length, and return what is queued,''','''    /// Take only the oldest runnable, for a caller that polls it next and
    /// queues nothing. Returns `None` if the mirrored length is zero or
    /// another take or the close has emptied the queue before it is locked.
    #[must_use]
    pub fn pop(&self) -> Option<Runnable> {
        if self.is_empty() {
            return None;
        }
        let mut queue = self.lock();
        let runnable = queue.runnables.pop_front();

        // Under the lock, as a take stores it.
        self.len.store(queue.runnables.len(), Ordering::Release);
        runnable
    }

    /// Refuse later pushes, store a zero length, and return what is queued,'''),
('''    impl Global {
        /// Take the oldest runnable.
        pub fn pop(&self) -> Option<Runnable> {
            if self.is_empty() {
                return None;
            }
            let mut queue = self.lock();
            let runnable = queue.runnables.pop_front();
            self.len.store(queue.runnables.len(), Ordering::Release);
            runnable
        }

        /// Whether the queue has closed.''','''    impl Global {
        /// Whether the queue has closed.'''),
])

edit('sched/pool.rs',[
('''//! [`Shift`] checks the global queue first every [global queue interval] picks.
//! Other picks try the local queue first. An empty local queue prompts a global
//! take if its mirror is nonzero, and an empty global take falls back to the
//! local queue. A global take appends a batch only when the run queue has room
//! below half full. A worker whose run queue stays at least half full can take
//! at most one global runnable per interval.
''','''//! [`Shift`] checks the global queue first on forced picks, at most [global
//! queue interval] picks apart. A worker whose polls are long gets them sooner:
//! each forced pick reads the clock once and scales the next countdown so that
//! forced picks come about [`GLOBAL_CHECK`] apart, shrinking at once, growing at
//! most twofold per forced pick, and never below [`MIN_SPAN`] picks, so the
//! run queue keeps every other pick. Other picks try the local queue first. An
//! empty local queue prompts a global take if its mirror is nonzero, and an
//! empty global take falls back to the local queue. A global take appends a
//! batch only when the run queue has room below half full. A forced take by a
//! worker whose run queue holds at most one runnable takes only the runnable it
//! polls next: what else it took would wait behind that runnable's next poll,
//! which can be long, alone where no thief takes it, while workers with shorter
//! polls reach the global queue sooner. A worker whose run queue stays at least
//! half full can take at most one global runnable per forced pick.
'''),
('''use std::{iter, sync::Arc, time::Instant};''','''use std::{
    iter, mem,
    sync::Arc,
    time::{Duration, Instant},
};'''),
('''/// Why a runnable is delivered, which decides whether a pool worker keeps it.''','''/// Time a busy pool worker aims to leave between forced checks of the global
/// queue, so global work waits about as long behind long polls as behind short
/// ones. The configured interval still bounds the picks between them.
pub const GLOBAL_CHECK: Duration = Duration::from_micros(200);

/// Fewest picks between forced checks of the global queue, so a worker keeps
/// polling its own run queue at least every other pick while global work waits.
pub const MIN_SPAN: u32 = 2;

/// Why a runnable is delivered, which decides whether a pool worker keeps it.'''),
('''    /// Take a share of the global queue: one runnable more than an even split''','''    /// Take only the oldest runnable of the global queue, for the caller to poll
    /// next, queueing nothing.
    #[inline]
    #[must_use]
    pub fn take_one(&self) -> Option<Runnable> {
        self.queues.global().pop()
    }

    /// Take a share of the global queue: one runnable more than an even split'''),
('''/// One pool worker's pick cadence for one drive loop: how many picks are left
/// before the one that looks at the global queue first, and the policy of that
/// fallback. It names no worker state, so the caller supplies the run queue pop
/// and keeps its own borrow scope around it.
pub struct Shift<'a> {
    /// The worker's pool.
    pool: &'a Pool,
    /// Picks left until the one that looks at the pool's global queue first.
    until_global: u32,
    /// Configured interval between forced global checks. An empty run queue
    /// can trigger an earlier check.
    interval: u32,
}

impl<'a> Shift<'a> {
    /// A cadence for a worker of `pool` that looks at the global queue first
    /// every `interval` picks. `interval` must be nonzero.
    pub const fn new(pool: &'a Pool, interval: u32) -> Self {
        Self {
            pool,
            until_global: interval,
            interval,
        }
    }

    /// Pick what to poll next: the global queue every `interval` picks,
    /// otherwise what `pop` returns from the worker's run queue, otherwise the
    /// global queue if its mirror is nonzero. A forced pick neither pops nor
    /// reads the mirror here, and a local hit reads no mirror.
    // The worker's drive loop is instantiated in the caller's crate, so its
    // common pick path needs to be available for inlining there.
    #[inline]
    pub fn step(&mut self, pop: impl FnOnce() -> Option<Runnable>) -> Pick {
        // The interval counts every pick, so runnables queued here cannot keep
        // the global queue waiting however fast they requeue. A countdown keeps
        // a division off this path.
        self.until_global -= 1;
        if self.until_global == 0 {
            self.until_global = self.interval;
            return Pick::Global;
        }''','''/// One pool worker's pick cadence for one drive loop: how many picks are left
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
    /// When the last forced check ran.
    checked: Instant,
    /// Whether the pending global pick is forced by the countdown.
    forced: bool,
}

impl<'a> Shift<'a> {
    /// A cadence for a worker of `pool` that looks at the global queue first
    /// at most every `interval` picks, and about every [`GLOBAL_CHECK`] when
    /// its polls are long. `interval` must be nonzero.
    pub fn new(pool: &'a Pool, interval: u32) -> Self {
        Self {
            pool,
            until_global: interval,
            interval,
            span: interval,
            checked: Instant::now(),
            forced: false,
        }
    }

    /// Pick what to poll next: the global queue when the countdown runs out,
    /// otherwise what `pop` returns from the worker's run queue, otherwise the
    /// global queue if its mirror is nonzero. A forced pick neither pops nor
    /// reads the mirror here, and a local hit reads no mirror.
    // The worker's drive loop is instantiated in the caller's crate, so its
    // common pick path needs to be available for inlining there.
    #[inline]
    pub fn step(&mut self, pop: impl FnOnce() -> Option<Runnable>) -> Pick {
        // The countdown counts every pick, so runnables queued here cannot keep
        // the global queue waiting however fast they requeue. A countdown keeps
        // a division and the clock off this path.
        self.until_global -= 1;
        if self.until_global == 0 {
            self.until_global = self.pace();
            self.forced = true;
            return Pick::Global;
        }'''),
('''    /// Return the oldest global runnable and append the rest of its capped
    /// share to `ready`, the worker's run queue. Fall back to the oldest run
    /// queue runnable if the global queue was empty.
    #[inline]
    #[must_use]
    pub fn take_global(&self, ready: &mut Ready) -> Option<Runnable> {
        self.pool.take(ready).or_else(|| ready.pop())
    }''','''    /// The countdown to the next forced pick, scaled from the last one so that
    /// the next forced pick follows about [`GLOBAL_CHECK`] after this one. It
    /// shrinks at once, grows at most twofold, and stays between [`MIN_SPAN`]
    /// and the configured interval, so short polls keep the interval. One clock
    /// read per forced pick, none at an interval of [`MIN_SPAN`] or less. Time
    /// parked counts too, so the first forced picks after a park come early,
    /// which costs a read of the global queue's mirror each.
    #[cold]
    #[inline(never)]
    fn pace(&mut self) -> u32 {
        if self.interval <= MIN_SPAN {
            return self.interval;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.checked).as_nanos().max(1);
        self.checked = now;
        let span = u128::from(self.span);
        let next = ((span * GLOBAL_CHECK.as_nanos() + elapsed / 2) / elapsed).min(2 * span);
        self.span = next.clamp(MIN_SPAN.into(), self.interval.into()) as u32;
        self.span
    }

    /// Return the oldest global runnable and append the rest of its capped
    /// share to `ready`, the worker's run queue. A forced pick by a worker whose
    /// run queue holds at most one runnable takes only the oldest. Fall back to
    /// the oldest run queue runnable if the global queue was empty.
    #[inline]
    #[must_use]
    pub fn take_global(&mut self, ready: &mut Ready) -> Option<Runnable> {
        // What a share queued behind a lone runnable would wait for that
        // runnable's next poll, alone where no thief takes it, while workers
        // with shorter polls reach the global queue sooner.
        let runnable = if mem::take(&mut self.forced) && ready.len() <= 1 {
            self.pool.take_one()
        } else {
            self.pool.take(ready)
        };
        runnable.or_else(|| ready.pop())
    }'''),
])

edit('runtime.rs',[
('''//! A pool worker looks at the global queue first every
//! [`Config::with_global_queue_interval`] picks. On other picks it tries the''','''//! A pool worker looks at the global queue first at most every
//! [`Config::with_global_queue_interval`] picks, and about every 200 us of
//! polling when its polls are long, then takes only one runnable if its run
//! queue holds at most one. On other picks it tries the'''),
('''    /// Set how often a busy pool worker looks at the global queue first: every
    /// `interval`th poll. Defaults to 31.
    ///
    /// Must be nonzero. A smaller interval starts tasks in the global queue''','''    /// Set how often a busy pool worker looks at the global queue first: at
    /// most every `interval`th poll. Defaults to 31.
    ///
    /// A worker whose polls are long looks sooner, about every 200 us of
    /// polling but at most every other poll, so global work waits about as long
    /// behind long polls as behind short ones.
    ///
    /// Must be nonzero. A smaller interval starts tasks in the global queue'''),
('''    fn take_global(local: &RefCell<Local>, shift: &Shift<'_>) -> Option<Runnable> {''','''    fn take_global(local: &RefCell<Local>, shift: &mut Shift<'_>) -> Option<Runnable> {'''),
])
