//! The state that one worker thread owns, and its access from that thread.
//!
//! [`Local`] holds a worker's pool seat, if any, its io_uring driver, mailbox,
//! [`WorkerTimers`], [`ServiceClock`], deferred batch, root wake flag and
//! closing flag. [`Scope`] installs the worker's handle for access through
//! [`Local::current`] and [`Local::with_current`]. The worker in [runtime]
//! drives it through its methods. Callbacks run and callers clone wakers
//! outside local borrows. Deferred wakes, waker drops and retired owners
//! collect in a batch for the worker to run.
//!
//! [`Local::seat_for`] gives access to the run queue of an open pool worker
//! whose task set matches. [`super::pool`] defines placement. A turn calls
//! [`Local::service`], applies mailbox messages through [`Local::apply`] and
//! calls [`Local::park`] when it needs to wait in the ring. Shutdown calls
//! [`Local::begin_closing`], [`Local::close_io`] and [`Local::take_driver`].
//! [`RootWaker`] marks the root ready here on its own worker and through the
//! mailbox elsewhere.
//!
//! [runtime]: crate::iouring::runtime

use super::{
    pool::Pool,
    queues::Ready,
    timers::{ServiceClock, Sleeper, Timers, WorkerTimers},
};
use crate::iouring::engine::{
    deferred::Deferred,
    driver::Driver,
    mailbox::{Mailbox, Message},
    park::Parker,
    request::Request,
    waiter::{Observation, Observer, WaiterId},
};
use std::{
    cell::RefCell,
    marker::PhantomData,
    mem,
    num::NonZeroU64,
    ptr,
    rc::Rc,
    sync::{Arc, Weak},
    task::{RawWakerVTable, Wake, Waker},
    time::Instant,
};

/// Which work a worker thread runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Pool worker at this index, polling ordinary tasks. Worker zero runs on
    /// the thread calling [`crate::Runner::start`] and shuts the runner down.
    Pool(u32),
    /// A worker with a thread and io_uring ring of its own, started for one
    /// dedicated or blocking task that it polls as its root.
    Dedicated,
}

impl Role {
    /// Whether this worker polls the pool's ordinary tasks.
    pub const fn is_pool(self) -> bool {
        matches!(self, Self::Pool(_))
    }

    /// Whether this is worker zero, which polls the runner's root and shuts the
    /// runner down.
    pub const fn owns_runner(self) -> bool {
        matches!(self, Self::Pool(0))
    }
}

/// A pool worker's seat in the pool: its index, the task set whose tasks it
/// polls, its run queue, and the pool itself. Dedicated workers have no seat.
struct Seat {
    /// Index of this worker in the pool, as in [`Role::Pool`].
    index: u32,
    /// Identity of the pool's task set, which [`Local::seat_for`] compares with
    /// a task's owner.
    tasks: NonZeroU64,
    /// The owner's end of this worker's FIFO run queue, whose shared end the
    /// pool keeps for thieves.
    ready: Ready,
    /// The pool, whose global queue and peers' timers this worker serves too.
    pool: Arc<Pool>,
}

/// Mutable execution state accessed only by its owning worker thread.
///
/// Polls and callbacks obtain this state through [`Self::current`] or
/// [`Self::with_current`]. They release each borrow before running user code,
/// including waker methods and destructors.
pub struct Local {
    /// This worker's seat, or `None` on a dedicated worker, which polls only
    /// its root.
    seat: Option<Seat>,
    /// The io_uring ring's owner, taken only after kernel retirement so it can
    /// be dropped unborrowed.
    driver: Option<Driver>,
    /// This worker's end of its sleep timers: the timers, their cached bound,
    /// the registrations of sleeps dropped here, and the rescue pacing.
    timers: WorkerTimers,
    /// Reject new registration and send wakes to the global queue, while
    /// allowing idempotent cancellation.
    closing: bool,
    /// This worker's service time and whether an idle wait left it stale (see
    /// [`super::timers`]).
    clock: ServiceClock,
    /// Root wake flag, set by local wakes or applied mailbox messages and
    /// taken before each root poll so a wake during the poll is kept.
    root_ready: bool,
    /// Strong mailbox ownership retained through kernel retirement.
    mailbox: Arc<Mailbox>,
    /// Callbacks and retired owners collected while Local is borrowed.
    deferred: Deferred,
}

impl Local {
    /// Construct an io_uring ring of `ring_size` SQ entries, keeping at most
    /// `storage_depth` storage operations in flight, on the thread that will
    /// own all its submissions, for a worker that waits through `parker`.
    ///
    /// A pool worker passes its `seat`: its index, its pool and the identity of
    /// the task set whose tasks it polls. It uses the mailbox and timers the
    /// pool created for it and takes the owner's end of its run queue. It
    /// panics if its index is out of range, if `parker` is not the parker the
    /// pool created for it, or if that end was already taken. A dedicated
    /// worker passes no seat, creates a mailbox for its word and its own
    /// timers, and has no run queue. An I/O error at startup returns before the
    /// run queue's owner is taken.
    pub fn new(
        parker: &Parker,
        ring_size: u32,
        storage_depth: usize,
        seat: Option<(u32, Arc<Pool>, NonZeroU64)>,
    ) -> std::io::Result<Self> {
        let (mailbox, timers) = match &seat {
            Some((index, pool, _)) => {
                let mailbox = pool.mailbox(*index).clone();
                assert!(
                    mailbox.unparker.unparks(parker),
                    "a pool worker must start with the parker the pool created for it"
                );
                (mailbox, pool.timers()[*index as usize].clone())
            }
            None => (
                Arc::new(Mailbox::new(parker.unparker())),
                Arc::new(Timers::new(Instant::now())),
            ),
        };
        let now = Instant::now();
        let driver = Driver::new(ring_size, storage_depth, parker.unparker(), now)?;

        // Only this worker pushes and pops, while the pool keeps the shared
        // end for thieves.
        let seat = seat.map(|(index, pool, tasks)| Seat {
            index,
            tasks,
            ready: pool.queue(index).owner(),
            pool,
        });
        Ok(Self {
            seat,
            driver: Some(driver),
            timers: WorkerTimers::new(timers, now),
            closing: false,
            clock: ServiceClock::new(now),
            root_ready: true,
            mailbox,
            deferred: Deferred::default(),
        })
    }

    /// Return the worker installed on this thread, including during cleanup.
    /// Returns `None` when no worker is installed or its TLS key has been destroyed.
    pub fn current() -> Option<Rc<RefCell<Self>>> {
        // Escaped wakers can run from native TLS destructors after this key is gone.
        CURRENT
            .try_with(|current| current.borrow().clone())
            .ok()
            .flatten()
    }

    /// Return the current worker if it owns `mailbox`, including during shutdown.
    #[inline(always)]
    pub fn owner(mailbox: &Weak<Mailbox>) -> Option<Rc<RefCell<Self>>> {
        let local = Self::current()?;

        // The weak reference preserves allocation identity without retaining a worker.
        let matches = ptr::eq(Arc::as_ptr(&local.borrow().mailbox), mailbox.as_ptr());
        matches.then_some(local)
    }

    /// Run `f` with the worker installed on this thread, or with `None` when
    /// no worker is installed or its TLS key has been destroyed. The worker is
    /// borrowed in place rather than through a clone of its handle, so the
    /// caller must hold no `Local` borrow, and `f` must run no user code while
    /// it holds the worker.
    #[inline]
    pub fn with_current<R>(f: impl FnOnce(Option<&mut Self>) -> R) -> R {
        let mut f = Some(f);

        // Escaped wakers can run from native TLS destructors after this key is gone.
        let result = CURRENT.try_with(|current| {
            let current = current.borrow();
            let local = current.as_ref()?;
            let f = f.take().expect("the closure must be taken only once");
            Some(f(Some(&mut local.borrow_mut())))
        });

        if let Ok(Some(result)) = result {
            return result;
        }

        // Without a worker, `f` runs outside the TLS borrow.
        let f = f.take().expect("the closure must be taken only once");
        f(None)
    }

    /// Move the runnables a steal moved into this pool worker's run queue and
    /// that it has not popped yet to the global queue, where any worker can
    /// take them (see [`Pool::offer`]). Does nothing on a dedicated or
    /// closing worker. With no stolen range in the run queue, this reads one
    /// field.
    #[inline]
    pub fn offer_stolen(&mut self) {
        if let Some(seat) = &mut self.seat
            && !self.closing
            && seat.ready.stolen() != 0
        {
            seat.pool.offer(&mut seat.ready, seat.index);
        }
    }

    /// This worker's run queue, pool and index, for a runnable of the task
    /// set `owner`, when this worker is a pool worker that polls that set's
    /// tasks and is not closing. A closing worker polls nothing more, so it
    /// serves no task set.
    #[inline]
    pub fn seat_for(&mut self, owner: NonZeroU64) -> Option<(&mut Ready, &Pool, u32)> {
        let Self { seat, closing, .. } = self;
        match seat {
            Some(seat) if seat.tasks == owner && !*closing => {
                Some((&mut seat.ready, &seat.pool, seat.index))
            }
            _ => None,
        }
    }

    /// This worker's index in `pool`, or `None` on a dedicated worker or a
    /// worker of another pool.
    pub fn index_in(&self, pool: &Pool) -> Option<u32> {
        let seat = self.seat.as_ref()?;
        ptr::eq(Arc::as_ptr(&seat.pool), pool).then_some(seat.index)
    }

    /// Which work this worker runs.
    pub const fn role(&self) -> Role {
        match &self.seat {
            Some(seat) => Role::Pool(seat.index),
            None => Role::Dedicated,
        }
    }

    /// This pool worker's run queue. Panics on a dedicated worker.
    #[inline]
    pub const fn ready(&self) -> &Ready {
        &self
            .seat
            .as_ref()
            .expect("the worker must be a pool worker")
            .ready
    }

    /// This pool worker's run queue, mutably. Panics on a dedicated worker.
    #[inline]
    pub const fn ready_mut(&mut self) -> &mut Ready {
        &mut self
            .seat
            .as_mut()
            .expect("the worker must be a pool worker")
            .ready
    }

    /// Whether this worker is closing. A closing worker rejects new
    /// registration and sends wakes to the global queue, while allowing
    /// idempotent cancellation.
    #[inline]
    pub const fn is_closing(&self) -> bool {
        self.closing
    }

    /// This worker's mailbox, which it owns through kernel retirement.
    #[inline]
    pub const fn mailbox(&self) -> &Arc<Mailbox> {
        &self.mailbox
    }

    /// Record a local wake of the root, which the next turn polls. A closing
    /// worker polls its root no more and ignores the wake.
    #[inline]
    const fn wake_root(&mut self) {
        if !self.closing {
            self.root_ready = true;
        }
    }

    /// Hand `request` to this worker's driver, observed by `observer`, at the
    /// current service time, and return its waiter ID. The driver takes
    /// ownership even when the SQ is full. The worker must not be closing.
    #[inline]
    pub fn admit(&mut self, request: Request, observer: Observer) -> WaiterId {
        let Self {
            driver,
            deferred,
            clock,
            ..
        } = self;
        driver
            .as_mut()
            .unwrap()
            .admit(request, observer, clock.now(), deferred)
    }

    /// Consume the retained result of the operation `id`, or check whether its
    /// observer needs `waker` installed in place of its own.
    #[inline]
    pub fn observe(&mut self, id: WaiterId, waker: &Waker) -> Observation {
        self.driver.as_mut().unwrap().observe(id, waker)
    }

    /// Install `waker`, cloned outside any borrow of the worker, as the
    /// observer of the operation `id`, and destroy the waker it displaces in
    /// the next callback batch.
    #[inline]
    pub fn install_waker(&mut self, id: WaiterId, waker: Waker) {
        let displaced = self.driver.as_mut().unwrap().set_waker(id, waker);
        self.deferred.drops.extend(displaced);
    }

    /// Release an operation on its worker, directly or through its mailbox.
    ///
    /// A worker whose mailbox is closed or gone has already taken responsibility
    /// for cleanup.
    pub fn release(mailbox: &Weak<Mailbox>, id: WaiterId) {
        if let Some(local) = Self::owner(mailbox) {
            // Owner-local drops also reach this path after the mailbox has closed.
            local.borrow_mut().orphan(id);
            return;
        }

        if let Some(mailbox) = mailbox.upgrade() {
            // If closure wins the race, worker cleanup will release the operation.
            let _ = mailbox.send(Message::Cancel(id));
        }
    }

    /// Detach observation without running callbacks under the local borrow.
    fn orphan(&mut self, id: WaiterId) {
        self.driver.as_mut().unwrap().orphan(id, &mut self.deferred);
    }

    /// Requests the driver still tracks, including queued ones, for the
    /// pending-operations gauge. Completed results waiting for their callers do
    /// not count.
    const fn pending_requests(&self) -> usize {
        self.driver.as_ref().unwrap().len()
    }

    /// Whether task polling or callbacks prevent the worker from parking. A
    /// pool worker also has the pool's global queue to take from.
    pub fn is_ready(&self) -> bool {
        let seat = self.seat.as_ref();
        seat.is_some_and(|seat| !seat.ready.is_empty())
            || self.root_ready
            || !self.deferred.is_empty()
            || seat.is_some_and(|seat| seat.pool.has_global())
    }

    /// Whether the deadline of a sleep's first poll on this worker has passed,
    /// given `created`, the sleep's creation time if it kept one (see
    /// [`ServiceClock::passed`]).
    #[inline]
    pub fn sleep_passed(&mut self, deadline: Instant, created: Option<Instant>) -> bool {
        self.clock.passed(deadline, created)
    }

    /// Register a sleep's `waker` at `deadline` in this worker's timers. The
    /// worker must not be closing.
    #[inline]
    pub fn register_sleep(&mut self, waker: Waker, deadline: Instant) -> Sleeper {
        self.timers.register(waker, deadline)
    }

    /// Queue the registration of a dropped sleep, or of one that a poll
    /// completed early, for removal without the timers' lock, if `sleeper`
    /// registered on this worker and the worker is not closing (see
    /// [`WorkerTimers::abandon`]). True means that the registration is queued
    /// for removal by the next service pass or by cleanup, and a peer's rescue
    /// may still fire it before then, not that the sleep has ended. The caller
    /// removes the registration itself otherwise.
    #[inline]
    pub fn abandon_sleep(&mut self, sleeper: &Sleeper) -> bool {
        self.timers.abandon(sleeper, self.closing)
    }

    /// Destroy `waker` in this worker's next callback batch, outside any borrow
    /// of the worker.
    #[inline]
    pub fn defer_drop(&mut self, waker: Waker) {
        self.deferred.drops.push(waker);
    }

    /// A time no later than the earliest firing time of a sleep or an installed
    /// request deadline. The drive loop services queued deadline registrations
    /// before parking.
    pub fn next_deadline(&self) -> Option<Instant> {
        [
            self.driver.as_ref().unwrap().next_deadline(),
            self.timers.next_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// [`Self::next_deadline`] for an idle park, after refreshing a finite
    /// sleep bound under the timers' lock. Drops and early completions can
    /// leave an early bound. Refreshing takes the sleep wheel's current bound,
    /// which can still be early. The driver's cached bound can also stay early
    /// after a request completes while other deadlines remain.
    pub fn park_deadline(&mut self) -> Option<Instant> {
        self.timers.refresh();
        self.next_deadline()
    }

    /// Service the io_uring ring and timers using one time sample, collecting
    /// callbacks, then count the requests the driver still tracks. Timer
    /// service first removes the registrations of sleeps dropped or completed
    /// early on this worker since the last pass, then expires due ones. A pool
    /// worker that is not closing also expires its peers' overdue timers, at
    /// most once per [`RESCUE_INTERVAL`](super::timers::RESCUE_INTERVAL).
    pub fn service(&mut self, defer_kernel_service: bool) -> Service {
        // First polls of sleeps compare their deadlines with this time until
        // the next pass or idle wait.
        let now = self.clock.sample();

        let Self {
            seat,
            driver,
            timers,
            closing,
            deferred,
            ..
        } = self;
        let result = driver
            .as_mut()
            .unwrap()
            .service(now, defer_kernel_service, deferred);
        let kernel_deferred = result.expect("io_uring driver service failed");

        // A pool worker caps its fires at its run queue's room, clamped to at
        // least one, and a dedicated worker, which has none, at a full budget.
        let pass = timers.service(
            now,
            || seat.as_ref().map_or(usize::MAX, |seat| seat.ready.room()),
            deferred,
        );

        // Both backlog checks are conservative. An early deadline bound or a
        // stale cancellation ID can keep the flag set.
        let driver = driver.as_ref().unwrap();
        let behind = pass.behind || driver.is_behind(now);

        // A peer stalled in a long poll cannot serve its own timers. A closing
        // worker runs no more tasks, so it leaves them to the others.
        if let Some(seat) = seat
            && !*closing
        {
            timers.rescue(
                seat.pool.timers(),
                seat.index as usize,
                now,
                pass.nanos,
                deferred,
            );
        }

        Service {
            kernel_deferred,
            behind,
            pending: self.pending_requests(),
            now,
        }
    }

    /// Apply one message from this worker's mailbox.
    pub fn apply(&mut self, message: Message) {
        match message {
            // Taken under the inbox lock, which orders the root's next poll
            // after the waking thread's writes. Sleeps rely on this (see
            // `RootWaker::is_current`).
            Message::WakeRoot => self.root_ready = true,
            Message::Forward(id, sender) => {
                let Self {
                    driver, deferred, ..
                } = self;
                driver.as_mut().unwrap().forward(id, sender, deferred);
            }
            Message::Cancel(id) => self.orphan(id),
        }
    }

    /// Take the root's wake flag before polling the root, so a wake during that
    /// poll sets it again.
    #[inline]
    pub fn take_root_ready(&mut self) -> bool {
        mem::take(&mut self.root_ready)
    }

    /// Whether the deferred batch holds callbacks or owners to destroy.
    #[inline]
    pub const fn has_deferred(&self) -> bool {
        !self.deferred.is_empty()
    }

    /// Exchange the deferred batch for `batch`, an emptied one, so the worker
    /// can run it outside the borrow while new work collects here.
    #[inline]
    pub const fn swap_deferred(&mut self, batch: &mut Deferred) {
        mem::swap(batch, &mut self.deferred);
    }

    /// Whether the driver has unfinished requests.
    #[inline]
    pub const fn has_requests(&self) -> bool {
        !self.driver.as_ref().unwrap().is_empty()
    }

    /// What a turn finds once its messages and callbacks have run.
    #[inline]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            ready: self.is_ready() || self.timers.has_dropped(),
            needs_kernel: self.has_requests(),
            pending_submissions: self.driver.as_ref().unwrap().has_pending_submissions(),
        }
    }

    /// Wait in the io_uring ring for activity or `deadline`, against `seen`,
    /// the sequence last observed on the word of `parker`, as [`Driver::park`]
    /// describes. Parking only enters the kernel and invokes no user callbacks.
    pub fn park(
        &mut self,
        parker: &Parker,
        seen: u32,
        deadline: Option<Instant>,
    ) -> std::io::Result<bool> {
        self.driver.as_mut().unwrap().park(parker, seen, deadline)
    }

    /// Reject new registration from now on.
    #[inline]
    pub const fn begin_closing(&mut self) {
        self.closing = true;
    }

    /// Detach local and forwarded observers and close the timers, collecting
    /// the callbacks this produces, then return how many requests the driver
    /// still tracks. Admission must be closed, so later I/O handle drops find
    /// no registration to detach and sleeps registered here release no waker.
    #[must_use]
    pub fn close_io(&mut self) -> usize {
        let Self {
            driver,
            timers,
            deferred,
            ..
        } = self;
        driver.as_mut().unwrap().close(deferred);

        // Registrations queued by sleeps dropped here before the worker
        // began closing leave first, so closure wakes no dropped sleep's
        // waker. A closing worker removes a dropped sleep's registration
        // at once, so none queues from now on.
        timers.close(deferred);
        self.pending_requests()
    }

    /// Take the driver after kernel retirement, so it can be dropped
    /// unborrowed. Panics if it still has unfinished requests, since their
    /// submissions may still reference resources it owns. A request whose
    /// operation CQE the kernel dropped stays unfinished, so the drain keeps
    /// entering the ring, that enter fails, and the retirement guard aborts the
    /// process before this is reached.
    #[inline]
    pub fn take_driver(&mut self) -> Option<Driver> {
        assert!(
            self.driver.as_ref().is_none_or(Driver::is_empty),
            "the io_uring driver must retire every request before it is taken"
        );
        self.driver.take()
    }

    /// Take a new service time, which first polls of sleeps compare their
    /// deadlines with until the next service pass or idle wait.
    #[inline]
    pub fn sample_clock(&mut self) {
        self.clock.sample();
    }

    /// Mark the service time stale after an idle wait, leaving the clock read
    /// to a first poll that needs it.
    #[inline]
    pub const fn mark_clock_stale(&mut self) {
        self.clock.mark_stale();
    }
}

/// What a service pass reports to its worker.
pub struct Service {
    /// Whether kernel service was deferred to an idle wait.
    pub kernel_deferred: bool,
    /// Whether the timers' pass was behind (see
    /// [`Pass::behind`](super::timers::Pass::behind)), or the driver was (see
    /// [`Driver::is_behind`]).
    pub behind: bool,
    /// Requests the driver still tracks after the pass, including queued ones,
    /// for the pending-operations gauge.
    pub pending: usize,
    /// The time the pass sampled, which the worker also paces its batches by.
    pub now: Instant,
}

/// What a turn finds once its messages and callbacks have run, which decides
/// whether the worker can wait.
pub struct Snapshot {
    /// Whether task polling, callbacks, or dropped sleeps awaiting removal keep
    /// the worker from waiting.
    pub ready: bool,
    /// Whether the driver has unfinished requests, which need the io_uring wait
    /// to advance.
    pub needs_kernel: bool,
    /// Whether staging or deadline registration must run before parking.
    pub pending_submissions: bool,
}

thread_local! {
    /// Checked access to the one worker allowed on the current thread.
    static CURRENT: RefCell<Option<Rc<RefCell<Local>>>> = const { RefCell::new(None) };
}

/// Thread-local worker access, cleared after mandatory cleanup on every exit.
pub struct Scope(
    /// Keeps the scope on the thread whose worker it installed, and makes
    /// [`Scope::install`] the only way to create one.
    PhantomData<*const ()>,
);

impl Scope {
    /// Reject nesting before any directory hold, thread, or io_uring ring is
    /// created.
    pub fn assert_vacant() {
        CURRENT.with(|current| {
            assert!(
                current.borrow().is_none(),
                "nested io_uring runtime entry is not supported"
            );
        });
    }

    /// Install one worker, retaining the entry check as a defensive invariant.
    pub fn install(local: Rc<RefCell<Local>>) -> Self {
        CURRENT.with(|current| {
            let mut current = current.borrow_mut();
            assert!(current.is_none(), "nested io_uring worker scope");
            *current = Some(local);
        });
        Self(PhantomData)
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|current| {
            // Worker still owns Local, so clearing TLS cannot destroy it under this borrow.
            current.borrow_mut().take();
        });
    }
}

thread_local! {
    /// The data and vtable of the waker that this thread's worker polls its
    /// root with, `None` while no worker drives a root on this thread.
    /// Loom runs every modeled thread on one OS thread, so under the loom
    /// feature the record is visible to all of them, and a model may poll
    /// with the root's waker only on the thread that installed it.
    static ROOT: std::cell::Cell<Option<(*const (), &'static RawWakerVTable)>> =
        const { std::cell::Cell::new(None) };
}

/// Waker for the root future, which the worker pins on its stack.
///
/// A wake must run without a `Local` borrow. It borrows the current worker's
/// `Local` to compare that worker's mailbox with its own, and on the owning
/// worker borrows it mutably to mark the root ready.
pub struct RootWaker {
    /// Worker polling the root, without extending its lifetime.
    mailbox: Weak<Mailbox>,
}

impl RootWaker {
    /// Allocate a waker that notifies the root of the worker behind `mailbox`.
    pub fn new(mailbox: Weak<Mailbox>) -> Arc<Self> {
        Arc::new(Self { mailbox })
    }

    /// Record `waker` as the one that this thread's worker polls its root
    /// with, until the returned scope drops. `waker` must be built from that
    /// worker's [`RootWaker`], and the worker must poll its root only inside
    /// the scope. Panics if this thread already holds a record.
    pub fn install(waker: &Waker) -> RootScope<'_> {
        assert!(ROOT.get().is_none(), "nested io_uring root scope");
        ROOT.set(Some((waker.data(), waker.vtable())));
        RootScope(PhantomData)
    }

    /// Whether `waker` is the one that this thread's worker polls its root
    /// with, which holds only inside that worker's [`RootScope`], for the
    /// recorded waker and its clones.
    ///
    /// Sleeps use this, as they use
    /// [`Task::is_waker`](super::task::Task::is_waker), to match a waker's
    /// identity by its address without the lock that guards their stored waker
    /// (see [`super::timers`]). A root waker's data is the shared allocation of
    /// its [`RootWaker`], which serves one root for life and which every clone
    /// keeps alive. That allocation is freed only after its last reference is
    /// released, by a thread that has acquired every earlier release, and the
    /// allocator orders a free before any later allocation at the same address.
    /// So another waker can share a consumed clone's identity only after
    /// everything that preceded the consumption.
    ///
    /// A wake of this waker also orders the root poll that it schedules after
    /// itself, as a task's wake does through its state, although a root has
    /// none. The scope's thread alone polls the root and marks it ready. A
    /// wake on that thread sets the root's flag in [`Local`]. A wake on any
    /// other thread sends [`Message::WakeRoot`] under the lock of the
    /// worker's mailbox, and the scope's thread takes the message under the
    /// same lock before it sets the flag. A poll on that thread with this
    /// waker therefore either follows the take, and observes everything that
    /// the waking thread wrote before the wake, or precedes it, and the
    /// worker polls the root again afterwards unless it stops driving the
    /// root first. A worker that has stopped ignores or discards the wake,
    /// and its scope has ended, so no poll matches this waker any more.
    #[inline]
    pub fn is_current(waker: &Waker) -> bool {
        ROOT.get().is_some_and(|(data, vtable)| {
            ptr::eq(waker.data(), data) && ptr::eq(waker.vtable(), vtable)
        })
    }
}

/// The record of a thread's root waker (see [`RootWaker::install`]), cleared
/// on drop.
#[must_use = "the record ends when the scope drops"]
pub struct RootScope<'a>(
    /// Borrows the waker, so that its allocation outlives the record, and
    /// keeps the scope on the thread that holds the record.
    PhantomData<(&'a Waker, *const ())>,
);

impl Drop for RootScope<'_> {
    fn drop(&mut self) {
        ROOT.set(None);
    }
}

impl Wake for RootWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(local) = Local::owner(&self.mailbox) {
            // Local wakes update readiness without a mailbox round trip.
            local.borrow_mut().wake_root();
            return;
        }

        if let Some(mailbox) = self.mailbox.upgrade() {
            // Sleeps rely on the inbox lock here to order the root's next
            // poll after this thread's writes (see `RootWaker::is_current`).
            let _ = mailbox.send(Message::WakeRoot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "loom"))]
    use crate::iouring::{
        engine::park::tests::notifications,
        placement::{WorkerMap, tests as placement_tests},
        sched::{
            idle::{Park, Searcher},
            pool::{Origin, Placed},
            queues::Ready,
            task::{AfterPoll, Runnable, Task, tests::task_of, with_root_poll},
            tasks::Tasks,
        },
    };

    /// A poll's second spawn takes back its first and pushes both into the
    /// global queue, and later spawns of the poll go there alone. A wake
    /// queued after the first spawn, beside it or after a thief took it,
    /// keeps the second spawn from taking back anything. Every task or root
    /// poll starts with a fresh record, so its first spawn stays local again,
    /// and a root poll that unwinds puts back the record it replaced, so the
    /// spawns after it are outside any poll.
    #[test]
    #[cfg(not(feature = "loom"))]
    fn test_burst_export_and_poll_reset() {
        let (pool, parkers) = Pool::new(2);
        let pool = Arc::new(pool);
        let tasks = Arc::new(Tasks::new(1));
        let local = Rc::new(RefCell::new(
            Local::new(&parkers[0], 64, 1, Some((0, pool.clone(), tasks.id()))).unwrap(),
        ));
        let _scope = Scope::install(local.clone());
        let spawn = {
            let (pool, tasks) = (pool.clone(), tasks.clone());
            move || {
                let (task, runnable) =
                    Task::new(std::future::pending::<()>(), &tasks, Arc::downgrade(&pool));
                runnable.spawn();
                task
            }
        };
        let local_len = || Local::with_current(|local| local.unwrap().ready().len());
        let take_global = || pool.take(local.borrow_mut().ready_mut()).unwrap();
        let take_local = || local.borrow_mut().ready_mut().pop().unwrap();

        // The root's first spawn stays local, and its second takes it back.
        let (first, second, third) = with_root_poll(|| {
            let first = spawn();
            assert_eq!(local_len(), 1);
            assert!(!pool.has_global());
            let second = spawn();
            let third = spawn();
            assert_eq!(local_len(), 0);
            (first, second, third)
        });
        for task in [first, second, third] {
            let runnable = take_global();
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            assert_eq!(local_len(), 0);
            runnable.discard();
            task.clear();
        }

        // A wake queued after a thief took the first spawn leaves a lone
        // runnable, which the second spawn must not take back, so that spawn
        // goes to the global queue alone.
        let mut thief = pool.queue(1).owner();
        with_root_poll(|| {
            let first = spawn();
            assert_eq!(pool.queue(0).steal_into(&mut thief), 1);
            let (woken, wake) =
                Task::new(std::future::pending::<()>(), &tasks, Arc::downgrade(&pool));
            {
                let mut local = local.borrow_mut();
                let (ready, pool, _) = local.seat_for(tasks.id()).unwrap();
                assert!(matches!(
                    pool.place(ready, 0, Origin::Wake, wake),
                    Placed::Local
                ));
            }
            let second = spawn();
            assert_eq!(local_len(), 1);
            let local_wake = take_local();
            assert_eq!(task_of(&local_wake).as_ptr(), woken.as_ptr());
            let global_spawn = take_global();
            assert_eq!(task_of(&global_spawn).as_ptr(), second.as_ptr());
            thief.pop().unwrap().discard();
            local_wake.discard();
            global_spawn.discard();
            for task in [first, woken, second] {
                task.clear();
            }
        });

        // A wake queued beside the first spawn leaves it no longer alone, so
        // the second spawn goes to the global queue alone and the first stays.
        with_root_poll(|| {
            let first = spawn();
            let (woken, wake) =
                Task::new(std::future::pending::<()>(), &tasks, Arc::downgrade(&pool));
            {
                let mut local = local.borrow_mut();
                let (ready, pool, _) = local.seat_for(tasks.id()).unwrap();
                assert!(matches!(
                    pool.place(ready, 0, Origin::Wake, wake),
                    Placed::Local
                ));
            }
            let second = spawn();
            assert_eq!(local_len(), 2);
            let global_spawn = take_global();
            assert_eq!(task_of(&global_spawn).as_ptr(), second.as_ptr());
            let local_spawn = take_local();
            assert_eq!(task_of(&local_spawn).as_ptr(), first.as_ptr());
            let local_wake = take_local();
            assert_eq!(task_of(&local_wake).as_ptr(), woken.as_ptr());
            for runnable in [global_spawn, local_spawn, local_wake] {
                runnable.discard();
            }
            for task in [first, woken, second] {
                task.clear();
            }
        });

        // A root poll that unwinds after exporting a pair leaves no record
        // behind. The next spawn is outside any poll and stays local in the
        // empty run queue, and the one after it goes to the global queue
        // alone, taking nothing back.
        let exported = RefCell::new(Vec::new());
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_root_poll(|| {
                exported.borrow_mut().push(spawn());
                exported.borrow_mut().push(spawn());
                panic!("the root poll unwinds");
            })
        }));
        assert!(unwound.is_err());
        let outside = spawn();
        assert_eq!(local_len(), 1);
        let later = spawn();
        assert_eq!(local_len(), 1);
        for task in exported.into_inner().into_iter().chain([later]) {
            let runnable = take_global();
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            runnable.discard();
            task.clear();
        }
        let runnable = take_local();
        assert_eq!(task_of(&runnable).as_ptr(), outside.as_ptr());
        runnable.discard();
        outside.clear();

        // A runnable with a global pick starts one burst. Its final child is
        // another runnable whose global pick must start a fresh poll. The
        // next local pick must start fresh even after that poll has spawned
        // its own lone candidate.
        let (final_task, final_runnable) = Task::new(
            {
                let spawn = spawn.clone();
                async move {
                    let task = spawn();
                    assert_eq!(local_len(), 1);
                    task.clear();
                }
            },
            &tasks,
            Arc::downgrade(&pool),
        );
        let (local_task, local_runnable) = Task::new(
            async move {
                assert_eq!(local_len(), 0);
                final_runnable.spawn();
                assert_eq!(local_len(), 1);
            },
            &tasks,
            Arc::downgrade(&pool),
        );
        let (middle_task, middle_runnable) = Task::new(
            async move {
                local_runnable.spawn();
                assert_eq!(local_len(), 1);
            },
            &tasks,
            Arc::downgrade(&pool),
        );
        let (burst_task, burst_runnable) = Task::new(
            {
                let pool = pool.clone();
                async move {
                    let first = spawn();
                    let second = spawn();
                    middle_runnable.spawn();
                    assert_eq!(local_len(), 0);
                    for task in [first, second] {
                        let runnable = Local::with_current(|local| {
                            pool.take(local.unwrap().ready_mut()).unwrap()
                        });
                        assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
                        runnable.discard();
                        task.clear();
                    }
                }
            },
            &tasks,
            Arc::downgrade(&pool),
        );

        pool.inject(burst_runnable, None);
        let poll = |runnable: Runnable, task: Task| {
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            assert!(matches!(runnable.poll(tasks.id()), AfterPoll::Retire(_)));
        };
        poll(take_global(), burst_task);
        poll(take_global(), middle_task);
        poll(take_local(), local_task);
        poll(take_local(), final_task);
        take_local().discard();
        assert_eq!(local_len(), 0);
        assert!(!pool.has_global());
    }

    /// A seated worker's exported spawns carry its index to the claim: in a
    /// pool whose workers 0-1 and 2-3 share fake domains, the pair worker
    /// three exports claims its parked peer, worker two, first, even when the
    /// thread runs on the other domain's CPU, and then the lowest worker.
    #[test]
    #[cfg(not(feature = "loom"))]
    fn test_exported_spawns_claim_the_spawners_peer() {
        let _cpu = placement_tests::on_cpu(0);
        let (pool, parkers) = Pool::with_map(4, WorkerMap::fake(&[2, 2]));
        let pool = Arc::new(pool);
        let tasks = Arc::new(Tasks::new(1));
        let local = Rc::new(RefCell::new(
            Local::new(&parkers[3], 64, 1, Some((3, pool.clone(), tasks.id()))).unwrap(),
        ));
        let _scope = Scope::install(local);
        let readies: Vec<Ready> = (0..3).map(|index| pool.queue(index).owner()).collect();
        let mut parked: Vec<Searcher<'_>> = (0..3).map(|index| pool.searcher(index)).collect();
        for (searcher, ready) in parked.iter_mut().zip(&readies) {
            assert_eq!(searcher.prepare_park(ready), Park::Wait);
        }

        let spawned: Vec<Task> = with_root_poll(|| {
            (0..2)
                .map(|_| {
                    let (task, runnable) =
                        Task::new(std::future::pending::<()>(), &tasks, Arc::downgrade(&pool));
                    runnable.spawn();
                    task
                })
                .collect()
        });
        let notified = |index: u32| notifications(&pool.mailbox(index).unparker) != 0;
        assert!(notified(2) && notified(0));
        assert!(!notified(1) && pool.idle().is_idle(1));

        pool.close();
        for searcher in &mut parked {
            searcher.finish_park();
        }
        for searcher in &mut parked {
            searcher.leave_search();
        }
        assert_eq!(pool.idle().search_count(), 0);
        for task in spawned {
            task.clear();
        }
    }

    /// In a pool of one worker, every spawn of a poll stays in the worker's
    /// run queue, since no other worker could take it from the global queue
    /// sooner.
    #[test]
    #[cfg(not(feature = "loom"))]
    fn test_one_worker_pool_keeps_every_spawn_of_a_poll_local() {
        let (pool, parkers) = Pool::new(1);
        let pool = Arc::new(pool);
        let tasks = Arc::new(Tasks::new(1));
        let local = Rc::new(RefCell::new(
            Local::new(&parkers[0], 64, 1, Some((0, pool.clone(), tasks.id()))).unwrap(),
        ));
        let _scope = Scope::install(local.clone());

        let spawned: Vec<Task> = with_root_poll(|| {
            (0..3)
                .map(|_| {
                    let (task, runnable) =
                        Task::new(std::future::pending::<()>(), &tasks, Arc::downgrade(&pool));
                    runnable.spawn();
                    task
                })
                .collect()
        });
        assert_eq!(local.borrow().ready().len(), 3);
        assert!(!pool.has_global());
        for task in spawned {
            let runnable = local.borrow_mut().ready_mut().pop().unwrap();
            assert_eq!(task_of(&runnable).as_ptr(), task.as_ptr());
            runnable.discard();
            task.clear();
        }
    }

    impl Local {
        /// The io_uring ring's owner. Panics once it was taken.
        pub const fn driver(&self) -> &Driver {
            self.driver.as_ref().unwrap()
        }

        /// Whether the io_uring ring's owner is still here, not yet taken after
        /// kernel retirement.
        pub const fn has_driver(&self) -> bool {
            self.driver.is_some()
        }

        /// This worker's end of its sleep timers.
        pub const fn timers(&self) -> &WorkerTimers {
            &self.timers
        }

        /// This worker's end of its sleep timers, mutably.
        pub const fn timers_mut(&mut self) -> &mut WorkerTimers {
            &mut self.timers
        }

        /// The pool this pool worker serves. Panics on a dedicated worker.
        pub fn pool(&self) -> &Pool {
            &self
                .seat
                .as_ref()
                .expect("the worker must be a pool worker")
                .pool
        }

        /// This worker's service time.
        pub const fn clock(&self) -> &ServiceClock {
            &self.clock
        }

        /// This worker's service time, mutably.
        pub const fn clock_mut(&mut self) -> &mut ServiceClock {
            &mut self.clock
        }
    }
}
