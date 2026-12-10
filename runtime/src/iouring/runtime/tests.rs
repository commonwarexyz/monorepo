//! Runner tests: configuration, task placement, reservations shared by
//! dedicated and blocking tasks, shutdown order, and each worker's drive loop
//! and cleanup. Also the hooks and fixtures that the test modules of the pool,
//! dedicated and blocking modules share, including hooks that pause a pool
//! worker at a point of its park.

use super::{
    super::{
        engine::{
            driver::tests::{fail_after_completion, make_file, on_service_while_acquiring},
            park::{
                Unparker,
                tests::{notifications, waiting},
            },
            proxy::tests::tickets_admitted,
            request::{RecvRequest, Request, RequestOutput, SyncRequest},
            waiter::{Observer, WaiterId},
        },
        operation::{Operation, start_sync},
        sched::{
            idle::tests::{WakePoint, on_wake_point},
            task::Task,
            timers,
        },
        slab::Id,
    },
    *,
};
pub(super) use crate::iouring::panics::tests::PanicPayload;
use crate::{
    Blob as _, IoBufMut, IoBufsMut, Listener as _, Metrics as _, Network as _, ReadOptions,
    Resolver as _, Runner as _, Sink as _, Storage as _, Strategizer as _, Stream as _,
    WriteOptions,
    utils::{extract_panic_message, reschedule},
};
use commonware_parallel::Strategy as _;
use commonware_utils::{NZDuration, NZUsize, channel::oneshot, sync::OwnedAsyncMutexGuard};
use futures::{
    FutureExt,
    executor::block_on,
    future::{pending, poll_fn},
    task::{ArcWake, waker},
};
use std::{
    cell::{Cell, RefCell},
    fs,
    future::{Pending, Ready},
    io::{self, Write as _},
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::Command,
    ptr,
    sync::{
        Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    task::Wake,
    thread::{self, ThreadId},
};

/// Bound individual synchronous channel waits within the test process.
pub(super) const TEST_TIMEOUT: Duration = Duration::from_secs(10);

impl Context {
    /// Shift the clock of the worker running the caller forward by `offset`, as
    /// if that much time had passed, and take a new service time so that I/O
    /// admission on this worker sees the shift at once. The shift lasts for the
    /// rest of the calling thread.
    pub fn advance_clock(&self, offset: Duration) {
        timers::tests::advance_clock(offset);
        Local::current()
            .expect("a worker must be current")
            .borrow_mut()
            .clock_mut()
            .sample();
    }
}

thread_local! {
    /// Whether the current test root requires progress without entering the idle path.
    static FORBID_PARK: Cell<bool> = const { Cell::new(false) };

    /// Index of the pool worker to fail, and whether it fails at thread launch
    /// (true) or at startup (false).
    static POOL_FAIL_AT: Cell<Option<(usize, bool)>> = const { Cell::new(None) };

    /// Whether the blocking I/O worker of the next runner started on this
    /// thread fails at thread launch (true) or at startup (false).
    static BLOCKING_IO_FAIL: Cell<Option<bool>> = const { Cell::new(None) };

    /// Whether the next native startup on this thread fails. Worker zero starts
    /// on the runner's thread, so this fails a runner's first worker.
    static FAIL_STARTUP: Cell<bool> = const { Cell::new(false) };

    /// Shared services of the runner whose pool last started, to observe their release.
    static POOL_SHARED: RefCell<Weak<Shared>> = const { RefCell::new(Weak::new()) };

    /// Pool of the runner whose pool last started, kept past the runner.
    static POOL_KEPT: RefCell<Option<Arc<Pool>>> = const { RefCell::new(None) };
}

/// Keeps a runner's pool past the runner, so that dropping it once the runner
/// has returned or unwound runs the checks of the pool's idle state outside any
/// unwind.
#[derive(Clone, Default)]
pub(super) struct KeptPool(Arc<Mutex<Option<Arc<Pool>>>>);

impl KeptPool {
    /// Keep the pool of the runner `context` belongs to.
    pub(super) fn keep(&self, context: &Context) {
        *self.0.lock() = Some(context.shared.pool.clone());
    }

    /// Run `check_pool` on the kept pool. Panics if none was kept.
    pub(super) fn check(&self) {
        check_pool(self.0.lock().take().expect("a pool must be kept"));
    }
}

/// Check that every task cell was freed, then drop the last reference to
/// `pool`. Each cell holds a weak reference to its pool, so none left means no
/// runnable leaked. The drop asserts that every worker withdrew from the idle
/// set and returned its search count.
pub(super) fn check_pool(pool: Arc<Pool>) {
    assert_eq!(
        Arc::strong_count(&pool),
        1,
        "the runner must release its pool"
    );
    assert_eq!(Arc::weak_count(&pool), 0, "every task cell must be freed");
    drop(pool);
}

/// Once a test arms `POOL_FAIL_AT`, record the runner's shared services and
/// pool so the test can check that both are released. Fail pool worker `index`
/// as armed, at thread launch or at startup, after the workers before it have
/// started.
pub fn before_pool_worker(shared: &Arc<Shared>, index: usize) -> Option<impl Drop> {
    let (fail_at, launch) = POOL_FAIL_AT.get()?;
    POOL_SHARED.with(|slot| *slot.borrow_mut() = Arc::downgrade(shared));
    POOL_KEPT.with(|slot| *slot.borrow_mut() = Some(shared.pool.clone()));
    if index != fail_at {
        return None;
    }
    POOL_FAIL_AT.set(None);
    assert!(!launch, "injected pool thread launch failure");
    Some(inject_worker_fault(
        FaultKey::Shared(Arc::downgrade(shared)),
        WorkerFault::Startup,
    ))
}

/// Once a test arms `BLOCKING_IO_FAIL`, record the runner's shared services
/// and pool so the test can check that both are released, and fail the
/// blocking I/O worker as armed, at thread launch or at startup.
pub(super) fn before_blocking_io(shared: &Arc<Shared>) -> Option<impl Drop> {
    let launch = BLOCKING_IO_FAIL.take()?;
    POOL_SHARED.with(|slot| *slot.borrow_mut() = Arc::downgrade(shared));
    POOL_KEPT.with(|slot| *slot.borrow_mut() = Some(shared.pool.clone()));
    assert!(!launch, "injected blocking I/O thread launch failure");
    Some(inject_worker_fault(
        FaultKey::Shared(Arc::downgrade(shared)),
        WorkerFault::Startup,
    ))
}

/// Clear the current thread's parking assertion when its test root finishes or unwinds.
struct ParkGuard;

impl Drop for ParkGuard {
    fn drop(&mut self) {
        FORBID_PARK.set(false);
    }
}

/// Per-runner owner identity for a [`WorkerFault`], without retaining the
/// runner's shared services or pool.
#[derive(Clone)]
pub(super) enum FaultKey {
    /// Startup faults for any worker of this runner that creates a ring.
    Shared(Weak<Shared>),
    /// Launch and release faults for this runner's dedicated gate.
    Dedicated(Weak<dedicated::Gate>),
    /// Launch, exit, and release faults for this runner's blocking pool.
    Blocking(Weak<blocking::Pool>),
}

impl FaultKey {
    /// Whether two keys target the same per-runner owner allocation.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Shared(left), Self::Shared(right)) => left.ptr_eq(right),
            (Self::Dedicated(left), Self::Dedicated(right)) => left.ptr_eq(right),
            (Self::Blocking(left), Self::Blocking(right)) => left.ptr_eq(right),
            _ => false,
        }
    }

    /// Whether this key targets the allocation at `owner`.
    fn ptr_eq(&self, owner: *const ()) -> bool {
        match self {
            Self::Shared(weak) => ptr::eq(weak.as_ptr().cast(), owner),
            Self::Dedicated(weak) => ptr::eq(weak.as_ptr().cast(), owner),
            Self::Blocking(weak) => ptr::eq(weak.as_ptr().cast(), owner),
        }
    }
}

/// One event intercepted within a selected runner's worker lifecycle.
pub(super) enum WorkerFault {
    /// Fail the creation of a dedicated or blocking thread, as a failed thread
    /// creation would.
    Launch,
    /// Fail io_uring ring initialization on the newly created worker thread.
    Startup,
    /// Run a callback on the thread that drops a reservation, once its
    /// dedicated gate or blocking pool is unlocked.
    AfterRelease(Box<dyn FnOnce() + Send>),
    /// Pause a blocking thread that has given up its slot, before it exits.
    BeforeBlockingExit(Box<dyn FnOnce() + Send>),
}

/// Fault state shared between a test and the worker threads of its runner.
struct WorkerFaultEntry {
    /// Per-runner owner identity without retaining the runtime's shared services.
    key: FaultKey,
    /// Event consumed once, leaving the registration until its guard drops.
    fault: Option<WorkerFault>,
}

/// Scoped injections indexed by owner so parallel runners cannot share faults.
static WORKER_FAULTS: Mutex<Vec<WorkerFaultEntry>> = Mutex::new(Vec::new());

/// Remove a runner's injection on scope exit, including if it was never consumed.
pub(super) struct WorkerFaultGuard(FaultKey);

impl Drop for WorkerFaultGuard {
    fn drop(&mut self) {
        let entry = {
            let mut faults = WORKER_FAULTS.lock();
            let index = faults
                .iter()
                .position(|entry| entry.key.same(&self.0))
                .expect("worker fault registration missing");
            faults.swap_remove(index)
        };

        // An unused callback can own arbitrary captures. Drop it after unlocking.
        drop(entry);
    }
}

/// Install a single lifecycle injection until the returned guard is dropped.
pub(super) fn inject_worker_fault(key: FaultKey, fault: WorkerFault) -> WorkerFaultGuard {
    let mut faults = WORKER_FAULTS.lock();
    assert!(
        !faults.iter().any(|entry| entry.key.same(&key)),
        "worker fault already installed"
    );
    faults.push(WorkerFaultEntry {
        key: key.clone(),
        fault: Some(fault),
    });
    WorkerFaultGuard(key)
}

/// Detach the selected event so it can run without holding the injection lock.
pub(super) fn take_worker_fault(
    owner: *const (),
    matches: impl FnOnce(&WorkerFault) -> bool,
) -> Option<WorkerFault> {
    let mut faults = WORKER_FAULTS.lock();
    let entry = faults.iter_mut().find(|entry| entry.key.ptr_eq(owner))?;

    if entry.fault.as_ref().is_some_and(matches) {
        entry.fault.take()
    } else {
        None
    }
}

/// Reject native initialization before the io_uring ring is created, on the
/// worker an injected fault selects or on the thread that armed
/// `FAIL_STARTUP`.
pub(super) fn before_startup(shared: &Arc<Shared>) -> io::Result<()> {
    if FAIL_STARTUP.take()
        || take_worker_fault(ptr::from_ref(&**shared).cast(), |fault| {
            matches!(fault, WorkerFault::Startup)
        })
        .is_some()
    {
        return Err(io::Error::other(
            "injected native worker initialization failure",
        ));
    }

    Ok(())
}

/// Run a one-shot callback after a reservation has been released and its gate
/// or blocking pool unlocked.
pub(super) fn after_release<T>(owner: &T) {
    if let Some(WorkerFault::AfterRelease(callback)) =
        take_worker_fault(ptr::from_ref(owner).cast(), |fault| {
            matches!(fault, WorkerFault::AfterRelease(_))
        })
    {
        callback();
    }
}

/// Count destruction of captures and futures across worker boundaries.
pub(super) struct DropCount(pub(super) Arc<AtomicUsize>);

impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Record whether the thread was unwinding when the value was destroyed.
struct UnwindObserver(Arc<Mutex<Option<bool>>>);

impl Drop for UnwindObserver {
    fn drop(&mut self) {
        *self.0.lock() = Some(thread::panicking());
    }
}

/// Dedicated gate or blocking pool whose reservation count stays active during
/// rejected-payload disposal.
pub(super) enum ReservationOwner {
    /// Dedicated gate, checking its live count.
    Dedicated(Arc<dedicated::Gate>),
    /// Blocking pool, checking its reservation count.
    Blocking(Arc<blocking::Pool>),
}

impl ReservationOwner {
    /// Current reservation count, taking the owner's lock to confirm it was
    /// released before disposal.
    fn count(&self) -> usize {
        match self {
            Self::Dedicated(gate) => gate.state().live,
            Self::Blocking(pool) => pool.state().reservations,
        }
    }
}

/// Future of a failed launch whose destructor checks that its reservation still
/// counts it.
pub(super) struct RejectedPayload {
    /// Gate or blocking pool kept unlocked with one reservation during disposal.
    pub(super) owner: ReservationOwner,
    /// Number of times the rejected future was destroyed.
    pub(super) drops: Arc<AtomicUsize>,
    /// Whether disposal also raises a failure for containment to handle.
    pub(super) panic_on_drop: bool,
}

impl Future for RejectedPayload {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<()> {
        panic!("rejected payload must never be polled");
    }
}

impl Drop for RejectedPayload {
    fn drop(&mut self) {
        // Taking the lock also checks that launch released it before disposal.
        assert_eq!(self.owner.count(), 1);
        self.drops.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic_on_drop, "rejected payload destructor failed");
    }
}

/// Environment variable naming the startup failure case a child process of
/// [`test_startup_failure_is_reported_once`] runs.
const STARTUP_FAILURE_CASE: &str = "COMMONWARE_IOURING_STARTUP_FAILURE_CASE";

/// Fail one native worker at startup, as named by `case`, and check that the
/// failure reaches the runner or the task's handle as configured.
fn run_startup_failure_case(case: &str) {
    let result = catch_unwind(AssertUnwindSafe(|| match case {
        // Worker zero fails on this thread before the root is built.
        "worker_zero" => {
            FAIL_STARTUP.set(true);
            Runner::new(config()).start(|_| async {});
        }

        // The second pool worker fails on its own thread before the root is
        // built.
        "pool_worker" => {
            POOL_FAIL_AT.set(Some((1, false)));
            Runner::new(config().with_worker_threads(NZUsize!(2))).start(|_| async {});
        }

        // A dedicated worker fails on its own thread while the root runs, which
        // closes the task's handle.
        "dedicated" | "dedicated_caught" => {
            let catch = case == "dedicated_caught";
            Runner::new(config().with_catch_panics(catch)).start(|context| async move {
                let _fault = inject_worker_fault(
                    FaultKey::Shared(Arc::downgrade(&context.shared)),
                    WorkerFault::Startup,
                );
                let failed = context.child("failed").dedicated().spawn(|_| async {});
                assert!(matches!(failed.await, Err(Error::Closed)));

                // Keep the root active until it observes an uncaught failure.
                if !catch {
                    pending::<()>().await;
                }

                assert_eq!(
                    context
                        .child("sibling")
                        .spawn(|_| async { 11 })
                        .await
                        .unwrap(),
                    11
                );
            });
        }

        // The blocking I/O worker fails on its own thread before the root is
        // built.
        "blocking_io" => {
            BLOCKING_IO_FAIL.set(Some(false));
            Runner::new(config()).start(|_| async {});
        }
        _ => panic!("unknown startup failure case {case}"),
    }));

    // Only caught task panics keep the runner running. Otherwise its failure
    // carries the startup error.
    let caught = case.ends_with("_caught");
    match result {
        Ok(()) => assert!(caught),
        Err(panic) => {
            assert!(!caught);
            assert!(
                extract_panic_message(&*panic)
                    .contains("injected native worker initialization failure")
            );
        }
    }
}

/// One worker with idle spinning disabled, so tests that set no worker count
/// place tasks deterministically and exercise the parking paths.
pub(super) fn config() -> Config {
    Config::new()
        .with_worker_threads(NZUsize!(1))
        .with_idle_spinner(SpinnerConfig::disabled())
}

/// Select a placement while preserving the unmodified default as a separate case.
fn placed(context: Context, mode: Option<Execution>) -> Context {
    match mode {
        None => context,
        Some(Execution::Dedicated) => context.dedicated(),
        Some(Execution::Shared(blocking)) => context.shared(blocking),
    }
}

/// Reject parking while the calling thread's test root is waiting for local progress.
fn forbid_park() -> ParkGuard {
    assert!(
        !FORBID_PARK.replace(true),
        "parking assertion already installed"
    );
    ParkGuard
}

/// Fail at the idle boundary if this test root still requires runnable work.
pub fn before_park() {
    assert!(!FORBID_PARK.get(), "callback work reached the idle path");
}

thread_local! {
    /// Whether this thread's worker offered, in its current turn, to defer
    /// kernel service to its wait, and whether its service deferred it.
    static KERNEL_SERVICE: Cell<(bool, bool)> = const { Cell::new((false, false)) };

    /// Turns of this thread's worker that have run their own service, the
    /// current one included once it has.
    static TURN: Cell<usize> = const { Cell::new(0) };
}

/// Record that the calling worker's current turn ran its own service, whether
/// the turn offered to defer kernel service to its wait, and whether that
/// service deferred it. A catch-up service is not recorded, so it belongs to
/// the turn that owed it.
pub fn record_kernel_service(offered: bool, deferred: bool) {
    KERNEL_SERVICE.set((offered, deferred));
    TURN.set(TURN.get() + 1);
}

/// The calling worker's current turn, counted from one at each turn's own
/// service. The turn's polls come before that service, so they still read the
/// turn before.
fn turn() -> usize {
    TURN.get()
}

/// Whether the calling worker's current turn offered to defer kernel service
/// to its wait, and whether its service deferred it.
fn kernel_service() -> (bool, bool) {
    KERNEL_SERVICE.get()
}

/// A point in a pool worker's park sequence where a test hook runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkPoint {
    /// After a search or a last look took work and the worker returned its
    /// search count, before the catch-up of a deferred kernel enter and the
    /// worker's next poll. Reached only when its run queue holds a runnable.
    Took,
    /// After a turn's service, messages and callbacks, before the worker
    /// decides whether to go round again, for pending work or a deadline that
    /// has passed, or to look for work before it parks. Reached on every turn.
    AfterMessages,
    /// After the worker's last readiness check and its search of the other
    /// run queues, before it publishes itself idle. A worker whose search ran
    /// and found nothing still holds its search count here.
    BeforeIdle,
    /// After the worker publishes itself idle and its last look leaves it to
    /// wait, finding nothing or leaving a backlog to a worker holding a count,
    /// before it waits.
    BeforeWait,
}

/// A callback for one pool worker's next park, keyed by the pool's address,
/// the worker's index, and the point.
type ParkHook = (usize, u32, ParkPoint, Box<dyn FnOnce() + Send>);

/// Whether a park hook is installed, so parks otherwise skip the lock. Set and
/// cleared under the hook list's lock.
static PARK_HOOKS_ARMED: AtomicBool = AtomicBool::new(false);

/// Callbacks each run once by one pool worker at one point of its park.
static PARK_HOOKS: Mutex<Vec<ParkHook>> = Mutex::new(Vec::new());

/// Run `hook` on worker `index` of `pool` when it next reaches `point`. The
/// hook runs on the worker's thread once the hook list is unlocked and outside
/// any borrow of the worker's local state, so it may borrow that state or
/// install another hook.
pub(super) fn on_next_park(
    pool: &Pool,
    index: u32,
    point: ParkPoint,
    hook: impl FnOnce() + Send + 'static,
) {
    let mut hooks = PARK_HOOKS.lock();
    hooks.push((ptr::from_ref(pool).addr(), index, point, Box::new(hook)));
    PARK_HOOKS_ARMED.store(true, Ordering::Release);
}

/// Run `hook` when the calling pool worker next reaches
/// [`ParkPoint::BeforeWait`], so after its latest service pass.
pub fn when_current_worker_waits(hook: impl FnOnce() + Send + 'static) {
    let local = Local::current().unwrap();
    let local = local.borrow();
    let Role::Pool(index) = local.role() else {
        panic!("only a pool worker waits idle");
    };

    on_next_park(local.pool(), index, ParkPoint::BeforeWait, hook);
}

/// Remove the hook installed for the calling pool worker at this point of its
/// park, if any, and run it once the hook list is unlocked and the worker's
/// local state is no longer borrowed. The caller holds no borrow of that state.
/// Does nothing on a solo worker.
pub fn at_park(point: ParkPoint) {
    if !PARK_HOOKS_ARMED.load(Ordering::Acquire) {
        return;
    }
    let hook = {
        let local = Local::current().expect("a park hook runs on a worker");
        let local = local.borrow();
        let Role::Pool(index) = local.role() else {
            return;
        };
        let key = ptr::from_ref(local.pool()).addr();
        let mut hooks = PARK_HOOKS.lock();
        let hook = hooks
            .iter()
            .position(|hook| hook.0 == key && hook.1 == index && hook.2 == point)
            .map(|at| hooks.swap_remove(at).3);

        // Under the lock, so a concurrent registration sets the flag after this
        // clears it.
        if hooks.is_empty() {
            PARK_HOOKS_ARMED.store(false, Ordering::Release);
        }
        hook
    };
    if let Some(hook) = hook {
        hook();
    }
}

thread_local! {
    /// Callback run once by this thread's runner after the pool has closed and
    /// before the supervision tree is aborted.
    pub(super) static BEFORE_ABORT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

thread_local! {
    /// One-shot signal for the first reservation wait on this thread.
    static WAITING: RefCell<Option<mpsc::Sender<()>>> = const { RefCell::new(None) };
}

/// Run a waiter on a fresh thread. Returning without entering a wait drops the
/// only sender, so the observer can distinguish that from a blocked wait.
pub(super) fn spawn_waiter<T: Send + 'static>(
    run: impl FnOnce() -> T + Send + 'static,
) -> (thread::JoinHandle<T>, mpsc::Receiver<()>) {
    let (waiting, observed) = mpsc::channel();
    let waiter = thread::spawn(move || {
        WAITING.with(|slot| *slot.borrow_mut() = Some(waiting));
        run()
    });

    (waiter, observed)
}

/// Arm a one-shot signal for the first reservation wait on the calling thread.
pub(super) fn arm_waiter() -> mpsc::Receiver<()> {
    let (waiting, observed) = mpsc::channel();
    WAITING.with(|slot| *slot.borrow_mut() = Some(waiting));
    observed
}

/// Signal under the gate lock so the final release cannot race ahead of the
/// condition variable's atomic unlock and wait.
pub(super) fn before_reservation_wait() {
    if let Some(waiting) = WAITING.with(RefCell::take) {
        let _ = waiting.send(());
    }
}

/// Whether the dedicated gate and the blocking pool had closed, recorded once
/// worker zero closes the task set.
type ClosedGates = Arc<Mutex<Option<(bool, bool)>>>;

thread_local! {
    /// Record the two gate states when worker zero closes the task set.
    static TASK_SET_CLOSED: RefCell<Option<ClosedGates>> = const { RefCell::new(None) };
}

/// Record the gate states right after worker zero closes the task set, if a
/// test armed `TASK_SET_CLOSED` on this thread.
pub(super) fn after_task_set_close(shared: &Shared) {
    if let Some(observed) = TASK_SET_CLOSED.with(RefCell::take) {
        *observed.lock() = Some((
            shared.dedicated.state().closed,
            shared.blocking.state().closed,
        ));
    }
}

/// Sends once when woken.
struct ClosureWake(Mutex<Option<mpsc::Sender<()>>>);

impl ArcWake for ClosureWake {
    fn wake_by_ref(this: &Arc<Self>) {
        if let Some(sender) = this.0.lock().take() {
            let _ = sender.send(());
        }
    }
}

/// Waits, bounded, for the receive's closure wake when destroyed.
struct AwaitClosure {
    woken: mpsc::Receiver<()>,
    done: mpsc::Sender<bool>,
}

impl Drop for AwaitClosure {
    fn drop(&mut self) {
        let woken = self.woken.recv_timeout(TEST_TIMEOUT).is_ok();
        let _ = self.done.send(woken);
    }
}

/// A timer callback that records its run and then fails its worker if `fail`.
struct CatchUpWake {
    /// Whether the callback ran.
    ran: AtomicBool,
    /// Whether the callback panics once it has recorded its run.
    fail: bool,
}

impl ArcWake for CatchUpWake {
    fn wake_by_ref(this: &Arc<Self>) {
        this.ran.store(true, Ordering::SeqCst);
        assert!(!this.fail, "injected pool worker callback failure");
    }
}

/// Whether worker `index` of `pool` is published idle and waits for a wake,
/// on its futex or in its io_uring wait.
pub(super) fn is_waiting(pool: &Pool, index: u32) -> bool {
    pool.idle().is_idle(index) && waiting(&pool.mailbox(index).unparker)
}

/// Block until every worker of `pool` waits for a wake, published idle with no
/// wake's claim and no search count held, both before and after the scan of the
/// waiting bits.
///
/// A worker a wake claimed shows its waiting bit until the wake's notification
/// clears it, and one seen waiting can resume before the scan ends, so the
/// waiting bits alone do not show a quiet pool. A worker that parks again
/// before the second look has polled what it took. Once nothing can wake a
/// task or push into the pool, this establishes that every task's poll has
/// returned, leaving each idle.
pub(super) fn wait_until_every_worker_waits(pool: &Pool) {
    let workers = pool.workers() as u32;
    let parked =
        || (0..workers).all(|index| pool.idle().is_idle(index)) && pool.idle().search_count() == 0;
    let deadline = Instant::now() + TEST_TIMEOUT;
    while !(parked() && (0..workers).all(|index| is_waiting(pool, index)) && parked()) {
        assert!(Instant::now() < deadline, "every worker must wait");
        thread::yield_now();
    }
}

/// Spin on the calling thread until `done` holds, failing with `what` after
/// the test's timeout.
pub(super) fn spin_until(done: impl Fn() -> bool, what: &str) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::hint::spin_loop();
    }
}

/// Run the callback a test installed for the window before the abort.
pub fn before_abort() {
    if let Some(callback) = BEFORE_ABORT.with(RefCell::take) {
        callback();
    }
}

/// Count destruction before injecting a task-disposal panic.
pub(super) struct PanickingDrop(pub(super) Arc<AtomicUsize>);

impl Drop for PanickingDrop {
    fn drop(&mut self) {
        // Count only after checking the borrow. Otherwise contain could
        // swallow a borrow panic and make the disposal test pass anyway.
        if let Some(local) = Local::current() {
            let _borrow = local.borrow_mut();
        }
        self.0.fetch_add(1, Ordering::Relaxed);
        panic!("task disposal panic");
    }
}

/// Spin on the calling thread until `started` holds a thread, then return it.
/// The spin keeps the calling worker from polling anything else.
pub(super) fn wait_started(started: &Mutex<Option<ThreadId>>) -> ThreadId {
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        if let Some(thread) = *started.lock() {
            return thread;
        }
        assert!(Instant::now() < deadline, "the task must start");
        std::hint::spin_loop();
    }
}

/// Spawn `f` from a thread outside the pool, so its first runnable goes to the
/// global queue, and block the calling worker until another worker has started
/// it. Returns the task's handle and the thread that started it.
pub(super) fn spawn_elsewhere<T, Fut>(context: &Context, f: Fut) -> (Handle<T>, ThreadId)
where
    T: Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let started = Arc::new(Mutex::new(None));
    let child = context.child("elsewhere");
    let handle = thread::spawn({
        let started = started.clone();
        move || {
            child.spawn(move |_| async move {
                *started.lock() = Some(thread::current().id());
                f.await
            })
        }
    })
    .join()
    .unwrap();
    let thread = wait_started(&started);
    assert_ne!(
        thread,
        thread::current().id(),
        "the task must not start on the caller"
    );
    (handle, thread)
}

/// Start a task on worker one that holds a receive in its io_uring ring when
/// `in_ring`, so worker one waits in its io_uring ring rather than on its
/// futex. Returns worker one's thread and the receive's peer.
pub(super) fn occupy_worker_one(
    context: &Context,
    in_ring: bool,
) -> (ThreadId, Option<UnixStream>) {
    if !in_ring {
        return (spawn_elsewhere(context, async {}).1, None);
    }
    let (socket, peer) = UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    let (_, other) = spawn_elsewhere(context, async move {
        let fd: Arc<OwnedFd> = Arc::new(socket.into());
        let _ = Operation::register(Request::Recv(RecvRequest {
            fd,
            buf: IoBufMut::with_capacity(1),
            offset: 0,
            len: 1,
            exact: true,
            deadline: None,
        }))
        .await;
    });
    (other, Some(peer))
}

/// A spin outlasting the test's timeout, so only a push's notification can end
/// it, as no message is sent.
fn endless_spinner() -> SpinnerConfig {
    SpinnerConfig {
        budget_us: 60_000_000,
        max_budget_us: 60_000_000,
        quick_wake_us: 60_000_000,
    }
}

/// A waker whose destruction panics, so the worker that destroys it, by
/// releasing its timer or running a deferred drop, fails.
pub(super) struct PanicOnDrop;

impl ArcWake for PanicOnDrop {
    fn wake_by_ref(_: &Arc<Self>) {}
}

impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        if !thread::panicking() {
            panic!("injected worker failure");
        }
    }
}

/// Wait in the root until every worker of `pool` waits for a wake. A thread
/// outside the pool runs [`wait_until_every_worker_waits`], so the root's own
/// worker parks as well.
pub(super) async fn every_worker_waits(pool: &Arc<Pool>) {
    let (go, idle) = oneshot::channel::<()>();
    let watcher = thread::spawn({
        let pool = pool.clone();
        move || {
            wait_until_every_worker_waits(&pool);
            go.send(()).unwrap();
        }
    });
    idle.await.unwrap();
    watcher.join().unwrap();
}

/// Wait inside a dedicated or blocking task until every prefetch read it
/// registered has completed into its unobserved result slot or forwarding
/// channel.
async fn wait_until_reads_land(context: &Context, dedicated: bool) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    poll_fn(|cx| {
        let landed = if dedicated {
            Local::current().unwrap().borrow().driver().is_empty()
        } else {
            tickets_admitted()
                && !context.shared.blocking_io.has_mail()
                && context.shared.pending_operations.get() == 0
                && waiting(&context.shared.blocking_io.unparker)
        };

        if landed {
            Poll::Ready(())
        } else {
            assert!(Instant::now() < deadline, "prefetch reads must land");
            if !dedicated {
                thread::yield_now();
            }

            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// Idle tasks a test wakes when it chooses. Each records its waker on its first
/// poll and returns pending, then counts its second poll and completes.
pub(super) struct Recorded {
    /// Wakers of the tasks polled once and not woken since.
    pub(super) wakers: Arc<Mutex<Vec<Waker>>>,
    /// Number of tasks polled a second time.
    pub(super) ran: Arc<AtomicUsize>,
    /// The tasks' handles.
    pub(super) tasks: Vec<Handle<()>>,
}

impl Recorded {
    /// Spawn `count` recording tasks.
    pub(super) fn spawn(context: &Context, count: usize) -> Self {
        let wakers = Arc::new(Mutex::new(Vec::new()));
        let ran = Arc::new(AtomicUsize::new(0));
        let tasks = (0..count)
            .map(|_| {
                let wakers = wakers.clone();
                let ran = ran.clone();
                let mut polled = false;
                context.child("recorded").spawn(move |_| {
                    poll_fn(move |cx| {
                        if polled {
                            ran.fetch_add(1, Ordering::SeqCst);
                            return Poll::Ready(());
                        }
                        polled = true;
                        wakers.lock().push(cx.waker().clone());
                        Poll::Pending
                    })
                })
            })
            .collect();
        Self { wakers, ran, tasks }
    }

    /// Wake every task recorded since the last wake.
    pub(super) fn wake(&self) {
        for waker in mem::take(&mut *self.wakers.lock()) {
            waker.wake();
        }
    }

    /// Number of tasks polled a second time.
    pub(super) fn ran(&self) -> usize {
        self.ran.load(Ordering::SeqCst)
    }
}

/// A callback that wakes the recorded tasks it holds, then blocks until another
/// worker has run one of them, and records that it finished. A search count its
/// worker held meanwhile would keep the kick of those wakes from reaching a
/// parked worker.
struct WakeAndWait {
    /// The recorded tasks' wakers.
    wakers: Arc<Mutex<Vec<Waker>>>,
    /// Number of recorded tasks polled a second time.
    ran: Arc<AtomicUsize>,
    /// Whether the callback finished.
    done: AtomicBool,
}

impl WakeAndWait {
    /// A callback that wakes `recorded`.
    fn new(recorded: &Recorded) -> Arc<Self> {
        Arc::new(Self {
            wakers: recorded.wakers.clone(),
            ran: recorded.ran.clone(),
            done: AtomicBool::new(false),
        })
    }

    /// Whether the callback finished.
    fn is_done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }
}

impl ArcWake for WakeAndWait {
    fn wake_by_ref(this: &Arc<Self>) {
        let wakers = mem::take(&mut *this.wakers.lock());
        if wakers.is_empty() {
            return;
        }
        for waker in wakers {
            waker.wake();
        }
        spin_until(
            || this.ran.load(Ordering::SeqCst) != 0,
            "another worker must run a task the callback woke",
        );
        this.done.store(true, Ordering::SeqCst);
    }
}

/// A callback that records the thread it starts on and that thread's turn, then
/// runs `then`.
struct InTurn {
    /// Where the callback started, once it has.
    started: Mutex<Option<(ThreadId, usize)>>,
    /// The callback proper.
    then: Arc<WakeAndWait>,
}

impl ArcWake for InTurn {
    fn wake_by_ref(this: &Arc<Self>) {
        this.started
            .lock()
            .get_or_insert((thread::current().id(), turn()));
        ArcWake::wake_by_ref(&this.then);
    }
}

/// Wakes the recorded tasks it holds when dropped, then waits a bounded time
/// for one of them to run, recording whether it did. It never panics, since
/// it runs while its worker unwinds.
struct WakeOnDrop {
    /// The recorded tasks' wakers.
    wakers: Arc<Mutex<Vec<Waker>>>,
    /// Number of recorded tasks polled a second time.
    ran: Arc<AtomicUsize>,
    /// Whether a woken task ran.
    progressed: Arc<AtomicBool>,
}

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        let wakers = mem::take(&mut *self.wakers.lock());
        if wakers.is_empty() {
            return;
        }
        for waker in wakers {
            waker.wake();
        }
        let deadline = Instant::now() + TEST_TIMEOUT;
        while self.ran.load(Ordering::SeqCst) == 0 {
            if Instant::now() >= deadline {
                return;
            }
            std::hint::spin_loop();
        }
        self.progressed.store(true, Ordering::SeqCst);
    }
}

/// Run a two-worker runner whose root makes worker zero unwind from `point` of
/// its next park once both workers wait. The root's destructor wakes two idle
/// tasks into worker zero's run queue. After checking the runner's failure and
/// the pool's idle state, return whether another worker ran one of them before
/// the destructor's bounded wait ended.
fn root_destructor_after_an_unwind_at(point: ParkPoint) -> bool {
    let progressed = Arc::new(AtomicBool::new(false));
    let kept = KeptPool::default();
    let keeper = kept.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let progressed = progressed.clone();
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(move |context| async move {
            keeper.keep(&context);
            let pool = context.shared.pool.clone();
            let woken = Recorded::spawn(&context, 2);
            let _guard = WakeOnDrop {
                wakers: woken.wakers.clone(),
                ran: woken.ran.clone(),
                progressed,
            };

            // Once every worker waits, both tasks are idle and worker one is
            // parked.
            every_worker_waits(&pool).await;
            on_next_park(&pool, 0, point, || panic!("injected unwind of worker zero"));
            pending::<()>().await;
        });
    }));
    let panic = result.expect_err("the injected unwind must fail the runner");
    assert!(extract_panic_message(&*panic).contains("injected unwind of worker zero"));
    kept.check();
    progressed.load(Ordering::SeqCst)
}

/// Where a pool worker runs a catch-up service whose callbacks run user code
/// while it may hold a search count.
#[derive(Clone, Copy, Debug)]
enum CatchUp {
    /// Going round again with a message pending.
    GoRound,
    /// Going round again because a deadline has passed.
    Deadline,
    /// Running again after the search before parking took work.
    AfterSearch,
}

/// A worker that goes round again at `catch_up` runs the kernel service its
/// turn deferred before its next polls, and returns its search count before
/// that catch-up service, because its callbacks run user code.
///
/// Worker one, holding a count and with a receive pending in its io_uring ring,
/// reaches the service with a timer, already due, that a hook registers after
/// the turn's own service. While worker two defers rescues, only the catch-up
/// service can collect the timer in this turn. The callback wakes two idle
/// tasks into worker one's run queue and blocks until worker two, parked, has
/// run one of them, while the root holds worker zero. A count held across the
/// callback would keep worker two asleep.
///
/// The hook also checks that the turn deferred its kernel service, and the
/// callback must start in that same turn. A worker that went round without the
/// catch-up would poll first and collect the timer in its next turn's own
/// service.
fn catch_up_callback_after_the_count_returns(catch_up: CatchUp) {
    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let pool = context.shared.pool.clone();

        // Keep worker two available to run the callback's tasks, but leave the
        // timer itself to worker one. Worker zero stays in this poll.
        let (armed, ready) = mpsc::channel();
        on_next_park(&pool, 2, ParkPoint::AfterMessages, move || {
            Local::current()
                .unwrap()
                .borrow_mut()
                .timers_mut()
                .defer_rescue_until(Instant::now() + TEST_TIMEOUT);
            armed.send(()).unwrap();
        });

        assert!(pool.mailbox(2).send(Message::WakeRoot).is_ok());
        ready.recv_timeout(TEST_TIMEOUT).unwrap();

        // Two tasks the root wakes into its own run queue, and two the
        // callback wakes into worker one's.
        let backlog = Recorded::spawn(&context, 2);
        let woken = Recorded::spawn(&context, 2);
        let trigger = WakeAndWait::new(&woken);
        let callback = Arc::new(InTurn {
            started: Mutex::new(None),
            then: trigger.clone(),
        });
        let owed = Arc::new(Mutex::new(None));
        every_worker_waits(&pool).await;

        // Worker one holds a receive in its io_uring ring, so its idle turns
        // defer kernel service and the catch-up runs it. Once it and worker two
        // have parked again, no count is held.
        let (socket, peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let _ = spawn_elsewhere(&context, async move {
            assert_eq!(thread::current().name(), Some("iou-pool-1"));
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let _ = Operation::register(Request::Recv(RecvRequest {
                fd,
                buf: IoBufMut::with_capacity(1),
                offset: 0,
                len: 1,
                exact: true,
                deadline: None,
            }))
            .await;
        });
        spin_until(
            || is_waiting(&pool, 1) && is_waiting(&pool, 2) && pool.idle().search_count() == 0,
            "workers one and two must park again",
        );

        // Register a timer on worker one after the turn's own service, already
        // due when it is inserted. The turn deferred its kernel service to the
        // wait it will not reach, so it owes the catch-up.
        let register = {
            let (callback, owed) = (callback.clone(), owed.clone());
            move || {
                assert_eq!(
                    kernel_service(),
                    (true, true),
                    "the turn must defer its kernel service"
                );
                *owed.lock() = Some((thread::current().id(), turn()));
                let waker = waker(callback);
                let local = Local::current().unwrap();
                {
                    let mut local = local.borrow_mut();
                    local.timers_mut().insert_due(waker);
                }
                assert!(!local.borrow().has_deferred());
            }
        };
        match catch_up {
            CatchUp::GoRound | CatchUp::Deadline => {
                // The root's kick claims worker one. It resumes holding the
                // count the kick took for it, with nothing to poll.
                on_next_park(&pool, 1, ParkPoint::AfterMessages, {
                    let pool = pool.clone();
                    move || {
                        assert_eq!(
                            pool.idle().search_count(),
                            1,
                            "worker one must hold the count the kick took for it"
                        );
                        register();
                        if let CatchUp::GoRound = catch_up {
                            assert!(pool.mailbox(1).send(Message::WakeRoot).is_ok());
                        }
                    }
                });
                backlog.wake();
            }
            CatchUp::AfterSearch => {
                // A foreign spawn claims worker one. Its search on the way back
                // to park finds nothing and keeps its count, so the kick of the
                // backlog the root queues meanwhile finds it held. The last
                // look then finds the backlog and searches again.
                let searching = Arc::new(AtomicBool::new(false));
                on_next_park(&pool, 1, ParkPoint::BeforeIdle, {
                    let pool = pool.clone();
                    let searching = searching.clone();
                    move || {
                        spin_until(
                            || pool.idle().search_count() == 1 && is_waiting(&pool, 2),
                            "worker two must park again",
                        );

                        // The last return of a count wakes a parked worker, so
                        // worker two must have been notified before the
                        // catch-up. The offer of what the search stole wakes it
                        // as well, but only with the catch-up's callbacks.
                        let notified = notifications(&pool.mailbox(2).unparker);
                        on_next_park(&pool, 1, ParkPoint::Took, {
                            let pool = pool.clone();
                            move || {
                                assert!(
                                    notifications(&pool.mailbox(2).unparker) > notified,
                                    "worker one must return its count before the catch-up"
                                );
                            }
                        });
                        searching.store(true, Ordering::SeqCst);
                        spin_until(
                            || pool.queue(0).is_stealable(),
                            "the root must queue a stealable backlog",
                        );
                        register();
                    }
                });
                let _ = spawn_elsewhere(&context, async {});
                spin_until(
                    || searching.load(Ordering::SeqCst),
                    "worker one must search",
                );
                backlog.wake();
            }
        }

        // The root stays in its poll until the callback has finished.
        spin_until(|| trigger.is_done(), "the callback must finish");

        // Worker one must collect the timer before polling again.
        let (owner_thread, owed_turn) = owed.lock().expect("worker one must register the timer");
        let (ran_thread, started_turn) = callback.started.lock().expect("the callback must start");
        assert_eq!(ran_thread, owner_thread, "a peer rescued the timer");
        assert_eq!(
            started_turn, owed_turn,
            "the catch-up service must run in the turn that owes it"
        );

        for task in backlog.tasks.into_iter().chain(woken.tasks) {
            task.await.unwrap();
        }
        drop(peer);
    });
}

/// A worker that steals one task from a backlog of `woken` woken tasks offers
/// it to the other workers before a catch-up's callbacks run, since a callback
/// may wait for exactly that task.
///
/// The root wakes two or three idle tasks into worker zero's run queue and
/// stays in its poll. The push that leaves two queued claims worker one, the
/// lowest parked worker, which holds a receive in its ring, so its kernel enter
/// is deferred. It steals the oldest task alone, half of the backlog rounded
/// down, and at that steal registers an already due timer, which only the
/// catch-up service collects. The timer's callback blocks on worker one until
/// the stolen task has run, which only worker two, parked, can do.
fn callback_waits_for_the_task_its_worker_stole_from_a_backlog(woken: usize) {
    /// A callback that blocks until `ran` is set, then records the thread it
    /// ran on.
    struct WaitForTask {
        /// Whether the stolen task ran.
        ran: Arc<AtomicBool>,
        /// The thread that finished the callback.
        done: Mutex<Option<ThreadId>>,
    }

    impl ArcWake for WaitForTask {
        fn wake_by_ref(this: &Arc<Self>) {
            spin_until(
                || this.ran.load(Ordering::SeqCst),
                "another worker must run the stolen task",
            );
            *this.done.lock() = Some(thread::current().id());
        }
    }

    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let pool = context.shared.pool.clone();
        let ran = Arc::new(AtomicBool::new(false));
        let trigger = Arc::new(WaitForTask {
            ran: ran.clone(),
            done: Mutex::new(None),
        });

        // The oldest woken task, which a steal takes, sets `ran`.
        let mut senders = Vec::new();
        let mut tasks = Vec::new();
        for i in 0..woken {
            let (sender, receiver) = oneshot::channel::<()>();
            senders.push(sender);
            let ran = (i == 0).then(|| ran.clone());
            tasks.push(context.child("queued").spawn(move |_| async move {
                receiver.await.unwrap();
                if let Some(ran) = ran {
                    ran.store(true, Ordering::SeqCst);
                }
            }));
        }

        // Worker one, the lowest parked worker, holds a receive in its
        // ring, so its idle turns defer kernel service.
        every_worker_waits(&pool).await;
        let (receiver, _peer) = occupy_worker_one(&context, true);
        every_worker_waits(&pool).await;

        // At the turn that steals, register a timer that is already due,
        // after the turn's own service, so only the catch-up collects it.
        // Worker two parks again first if a kick woke it.
        let thief = Arc::new(Mutex::new(None));
        on_next_park(&pool, 1, ParkPoint::Took, {
            let pool = pool.clone();
            let thief = thief.clone();
            let trigger = trigger.clone();
            move || {
                *thief.lock() = Some(thread::current().id());
                assert_eq!(kernel_service(), (true, true), "the enter must be deferred");
                let local = Local::current().unwrap();
                assert_eq!(
                    local.borrow().ready().len(),
                    1,
                    "the steal must take one task"
                );
                spin_until(
                    || is_waiting(&pool, 2) && pool.idle().search_count() == 0,
                    "worker two must wait",
                );
                local.borrow_mut().timers_mut().insert_due(waker(trigger));
            }
        });

        // Wake every task into this worker's run queue, which claims worker
        // one, then stay in the root's poll until the callback has
        // finished.
        for sender in senders {
            sender.send(()).unwrap();
        }
        spin_until(|| trigger.done.lock().is_some(), "the callback must finish");
        let thief = (*thief.lock()).expect("worker one must steal the task");
        assert_eq!(thief, receiver, "worker one must hold the receive");
        assert_eq!(
            *trigger.done.lock(),
            Some(thief),
            "the callback must run on the worker that stole the task"
        );
        for task in tasks {
            task.await.unwrap();
        }
    });
}

/// Spin until `flag` is set or the test's timeout passes. Returns whether it
/// was set.
fn wait_for(flag: &AtomicBool) -> bool {
    let deadline = Instant::now() + TEST_TIMEOUT;
    while !flag.load(Ordering::SeqCst) {
        if Instant::now() >= deadline {
            return false;
        }
        std::hint::spin_loop();
    }
    true
}

/// What a [`BlockOnDrop`] callback records, shared with its test.
#[derive(Default)]
struct Blocked {
    /// Set once the callback starts.
    entered: AtomicBool,
    /// Set by the task the callback waits for.
    target: AtomicBool,
    /// Whether the callback saw `target` set.
    ran: AtomicBool,
    /// Set once the callback returns.
    done: AtomicBool,
}

impl Blocked {
    /// A waker whose drop runs the callback, for a test to defer through
    /// [`Local::defer_drop`], so a worker's callback batch runs it.
    fn callback(self: &Arc<Self>) -> Waker {
        waker(Arc::new(BlockOnDrop(self.clone())))
    }

    /// Spin until the callback has started and returned, which it does within
    /// the test's timeout of its start, and check that it saw its task run,
    /// failing with `what`.
    fn check(&self, what: &str) {
        spin_until(
            || self.entered.load(Ordering::SeqCst),
            "the callback must start",
        );
        while !self.done.load(Ordering::SeqCst) {
            std::hint::spin_loop();
        }
        assert!(self.ran.load(Ordering::SeqCst), "{what}");
    }
}

/// A deferred callback that blocks its worker until a task has run, or the
/// test's timeout passes, as a callback that waits for a task does.
struct BlockOnDrop(
    /// What the callback records.
    Arc<Blocked>,
);

impl ArcWake for BlockOnDrop {
    fn wake_by_ref(_: &Arc<Self>) {}
}

impl Drop for BlockOnDrop {
    fn drop(&mut self) {
        let blocked = &self.0;
        blocked.entered.store(true, Ordering::SeqCst);
        blocked
            .ran
            .store(wait_for(&blocked.target), Ordering::SeqCst);
        blocked.done.store(true, Ordering::SeqCst);
    }
}

/// Spawn `count` tasks that each wait for a message. The task at `target`
/// then sets `blocked`'s target, and the oldest runs `first` in its poll.
/// Returns the senders and the tasks, oldest first.
fn spawn_waiting(
    context: &Context,
    count: usize,
    blocked: &Arc<Blocked>,
    target: usize,
    first: impl FnOnce() + Send + 'static,
) -> (Vec<oneshot::Sender<()>>, Vec<Handle<()>>) {
    let mut first = Some(first);
    (0..count)
        .map(|index| {
            let (sender, receiver) = oneshot::channel::<()>();
            let blocked = blocked.clone();
            let first = first.take();
            let task = context.child("queued").spawn(move |_| async move {
                receiver.await.unwrap();
                if let Some(first) = first {
                    first();
                }
                if index == target {
                    blocked.target.store(true, Ordering::SeqCst);
                }
            });
            (sender, task)
        })
        .unzip()
}

/// Stage worker one's steal of half the backlog the root is about to wake into
/// worker zero's run queue. Worker two, which would otherwise be woken for the
/// backlog or steal it, waits at its next turn until `blocked`'s callback
/// starts. Worker one, which the backlog's kick wakes, waits at its next turn
/// until `published` is set, then steals, checks that it took `taken`, and
/// runs `at_steal`.
fn stage_a_steal(
    pool: &Arc<Pool>,
    blocked: &Arc<Blocked>,
    published: &Arc<AtomicBool>,
    taken: usize,
    at_steal: impl FnOnce() + Send + 'static,
) {
    let waiting = Arc::new(AtomicBool::new(false));
    on_next_park(pool, 2, ParkPoint::AfterMessages, {
        let blocked = blocked.clone();
        let waiting = waiting.clone();
        move || {
            waiting.store(true, Ordering::SeqCst);
            spin_until(
                || blocked.entered.load(Ordering::SeqCst),
                "the thief must start its callback",
            );
        }
    });
    pool.mailbox(2).unparker.unpark();
    spin_until(
        || waiting.load(Ordering::SeqCst),
        "worker two must reach its gate",
    );

    on_next_park(pool, 1, ParkPoint::AfterMessages, {
        let published = published.clone();
        move || {
            spin_until(
                || published.load(Ordering::SeqCst),
                "the root must wake every task",
            );
        }
    });
    on_next_park(pool, 1, ParkPoint::Took, move || {
        let queued = Local::current().unwrap().borrow().ready().len();
        assert_eq!(queued, taken, "the steal must take half the backlog");
        at_steal();
    });
}

/// A worker whose catch-up callback waits for a task it stole offers the
/// batch it stole to the other workers, and a peer that looks after the offer
/// runs that task.
///
/// The root wakes `woken` idle tasks into worker zero's run queue and stays in
/// its poll. Worker one, with a receive in its ring, steals the older half, and
/// at that steal defers a callback that blocks until the newest task of that
/// half has run. Worker two is held at a gate until that callback starts.
fn callback_waits_for_a_task_in_a_stolen_batch(woken: usize) {
    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let pool = context.shared.pool.clone();
        let blocked = Arc::new(Blocked::default());
        let (senders, tasks) = spawn_waiting(&context, woken, &blocked, woken / 2 - 1, || {});
        every_worker_waits(&pool).await;
        let (_, _peer) = occupy_worker_one(&context, true);
        every_worker_waits(&pool).await;

        let published = Arc::new(AtomicBool::new(false));
        stage_a_steal(&pool, &blocked, &published, woken / 2, {
            let blocked = blocked.clone();
            move || {
                assert_eq!(kernel_service(), (true, true), "the enter must be deferred");
                let local = Local::current().unwrap();
                local.borrow_mut().defer_drop(blocked.callback());
            }
        });
        for sender in senders {
            sender.send(()).unwrap();
        }
        published.store(true, Ordering::SeqCst);
        blocked.check("another worker must run the stolen task the callback waits for");
        for task in tasks {
            task.await.unwrap();
        }
    });
}

/// An identity no request has, so neither its cancellation nor its forward
/// makes the worker that applies it ready.
pub(super) fn stale_waiter() -> WaiterId {
    WaiterId(Id {
        index: u32::MAX,
        generation: 0,
    })
}

/// What worker one did in the turn after a notification, read at the turn's
/// [`ParkPoint::AfterMessages`].
#[derive(Debug)]
struct Turn {
    /// Whether the turn offered to defer kernel service to its wait.
    offered: bool,
    /// Whether the turn's service deferred kernel service to its wait.
    deferred: bool,
    /// Whether the turn could not finish while another thread held worker
    /// one's inbox lock, so it took or tried to take from the mailbox.
    blocked: bool,
    /// Whether the mailbox still reported mail when the turn finished.
    mail: bool,
}

/// Hold worker `index`'s inbox lock on another thread until the returned
/// sender signals the end of the turn being checked, or until [`RESCUE`]
/// passes. The holder returns whether it gave up waiting, which means the
/// turn needed the lock.
fn hold_inbox(pool: &Arc<Pool>, index: u32) -> (mpsc::Sender<()>, thread::JoinHandle<bool>) {
    let (held, ready) = mpsc::channel();
    let (release, finished) = mpsc::channel();
    let pool = pool.clone();
    let holder = thread::spawn(move || {
        let _inbox = pool.mailbox(index).lock_inbox();
        held.send(()).unwrap();
        finished.recv_timeout(RESCUE).is_err()
    });
    ready.recv().unwrap();
    (release, holder)
}

/// Notify worker one, parked in its ring with a receive in flight, first
/// with a pool claim and then with a message, each just before it waits, and
/// report the turn that follows each notification. Another thread holds
/// worker one's inbox lock through the turn after the claim.
fn claim_then_mail() -> [Turn; 2] {
    let (sender, turns) = mpsc::channel();
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        let pool = context.shared.pool.clone();
        spin_until(|| is_waiting(&pool, 1), "worker one must start and park");

        // Report the next turn of worker one. A holder of its inbox lock is
        // released once the turn has finished, and reports whether it gave up
        // waiting first.
        let report = {
            let pool = pool.clone();
            move |sender: mpsc::Sender<Turn>,
                  holder: Option<(mpsc::Sender<()>, thread::JoinHandle<bool>)>| {
                let hooked = pool.clone();
                on_next_park(&pool, 1, ParkPoint::AfterMessages, move || {
                    let (offered, deferred) = kernel_service();
                    let blocked = holder.is_some_and(|(release, holder)| {
                        let _ = release.send(());
                        holder.join().unwrap()
                    });
                    let turn = Turn {
                        offered,
                        deferred,
                        blocked,
                        mail: hooked.mailbox(1).has_mail(),
                    };
                    sender.send(turn).unwrap();
                });
            }
        };

        // Once the receive is in flight and worker one is about to wait, a
        // push from another thread claims it. Worker zero spins in this root
        // until both turns are reported, so the claim cannot select it.
        let claimant = context.child("claimant");
        on_next_park(&pool, 1, ParkPoint::BeforeWait, {
            let pool = pool.clone();
            let sender = sender.clone();
            move || {
                report(sender.clone(), Some(hold_inbox(&pool, 1)));
                thread::spawn(move || drop(claimant.spawn(|_| async {})))
                    .join()
                    .unwrap();

                // At the next wait, worker one's mailbox gets a message.
                let hooked = pool.clone();
                on_next_park(&pool, 1, ParkPoint::BeforeWait, move || {
                    let mailbox = hooked.mailbox(1);
                    report(sender, None);
                    let stale = Message::Cancel(stale_waiter());
                    assert!(mailbox.send(stale).is_ok());
                });
            }
        });
        let (_, _peer) = occupy_worker_one(&context, true);
        let deadline = Instant::now() + TEST_TIMEOUT;
        let mut reported = Vec::new();
        while reported.len() < 2 {
            assert!(
                Instant::now() < deadline,
                "worker one must report two turns"
            );
            reported.extend(turns.try_recv());
            std::hint::spin_loop();
        }
        reported.try_into().unwrap()
    })
}

/// How long a test waits for progress that must not need a rescue, such as a
/// sync after its permit is released or a turn that must finish without the
/// inbox lock another thread holds, before it gives up. It is well before
/// worker zero's ten second process metrics tick.
const RESCUE: Duration = Duration::from_secs(5);

/// Unpark the worker of `unparker` unless `progress` reports within
/// [`RESCUE`], recording in `rescued` that it needed the notification.
fn rescue_after(
    progress: mpsc::Receiver<()>,
    unparker: Unparker,
    rescued: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        if progress.recv_timeout(RESCUE).is_err() {
            rescued.store(true, Ordering::Relaxed);
            unparker.unpark();
        }
    })
}

/// Capture that reenters the runner during disposal of a refused launch.
struct RefusedLaunchDrop<F: Fn()> {
    /// Thread that called `spawn`, which must run this destructor.
    caller: ThreadId,
    /// Descendant of the refused task, already aborted before disposal.
    descendant: Arc<Tree>,
    /// Running-task metric for the refused task, already zero before disposal.
    running: raw::Gauge,
    /// Unaborted sibling context used to reenter the runtime during disposal.
    sibling: Context,
    /// Placement-specific check run outside runtime locks while any reservation
    /// is still held.
    check: F,
    /// Number of times this destructor ran.
    drops: Arc<AtomicUsize>,
    /// Whether this destructor panics after its checks.
    panic_on_drop: bool,
}

impl<F: Fn()> Drop for RefusedLaunchDrop<F> {
    fn drop(&mut self) {
        assert_eq!(thread::current().id(), self.caller);
        assert!(Tree::child(&self.descendant).1);
        assert_eq!(self.running.get(), 0);

        (self.check)();

        // Reenter the runtime for every placement using an unaborted sibling
        // context. Closure must refuse every nested spawn without deadlocking
        // or invoking its factory.
        for execution in [
            Execution::Shared(false),
            Execution::Dedicated,
            Execution::Shared(true),
        ] {
            let mut nested = self.sibling.child("reentrant");
            nested.execution = execution;
            let handle = nested.spawn(|_| -> Ready<()> {
                panic!("a closed runner must not invoke a reentrant factory");
            });

            assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        }

        self.drops.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic_on_drop, "refused launch destructor failed");
    }
}

/// A launch refused after its task set, dedicated gate or blocking pool closes,
/// before the runner aborts the supervision tree.
pub(super) struct Refusal {
    publisher: JoinHandle<()>,
    drops: Arc<AtomicUsize>,
    polled: Arc<AtomicBool>,
}

impl Refusal {
    /// Check again after shutdown, when even a queued task has been destroyed.
    pub(super) fn check(self) {
        self.publisher.join().unwrap();
        assert_eq!(self.drops.load(Ordering::SeqCst), 1);
        assert!(!self.polled.load(Ordering::SeqCst));
    }
}

/// Hold a foreign factory until closure. Check the placement before releasing
/// the factory, during disposal with its reservation held, and after release.
pub(super) async fn refuse_launch(
    child: Context,
    sibling: Context,
    panic_on_drop: bool,
    fault: Option<FaultKey>,
    check: impl Fn(usize) + Clone + Send + 'static,
) -> Refusal {
    let (release, released) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let sibling_tree = sibling.tree.clone();
    let before = check.clone();
    BEFORE_ABORT.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            before(1);
            assert!(!Tree::child(&sibling_tree).1);
            let _fault = fault.map(|key| inject_worker_fault(key, WorkerFault::Launch));
            release.send(()).unwrap();
            finished.recv_timeout(TEST_TIMEOUT).unwrap();
        }));
    });

    let label = Label::task(child.name.clone(), child.execution);
    let running = child
        .shared
        .metrics
        .tasks_running
        .get_or_create(&label)
        .clone();
    let drops = Arc::new(AtomicUsize::new(0));
    let polled = Arc::new(AtomicBool::new(false));
    let (entered, entering) = oneshot::channel();
    let publisher = thread::spawn({
        let drops = drops.clone();
        let polled = polled.clone();
        move || {
            let caller = thread::current().id();
            let during = check.clone();
            let drop_running = running.clone();
            let drop_count = drops.clone();
            let task_polled = polled.clone();
            let result = catch_unwind(AssertUnwindSafe(move || {
                child.spawn(move |inner| {
                    let descendant = inner.child("descendant").tree;
                    entered.send(()).unwrap();
                    released.recv_timeout(TEST_TIMEOUT).unwrap();
                    let guard = RefusedLaunchDrop {
                        caller,
                        descendant,
                        running: drop_running,
                        sibling,
                        check: move || during(1),
                        drops: drop_count,
                        panic_on_drop,
                    };
                    async move {
                        let _guard = guard;
                        task_polled.store(true, Ordering::SeqCst);
                    }
                })
            }));

            if panic_on_drop {
                let panic = result.err().expect("refused launch destructor must panic");
                assert_eq!(
                    extract_panic_message(&*panic),
                    "refused launch destructor failed"
                );
            } else {
                assert!(matches!(
                    result.unwrap().now_or_never(),
                    Some(Err(Error::Closed))
                ));
            }

            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert!(!polled.load(Ordering::SeqCst));
            assert_eq!(running.get(), 0);
            check(0);
            done.send(()).unwrap();
        }
    });

    entering.await.unwrap();
    Refusal {
        publisher,
        drops,
        polled,
    }
}

/// Wait up to [`TEST_TIMEOUT`] for all dedicated workers to finish cleanup.
async fn until_dedicated(context: &Context) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    while context.shared.dedicated.state().live != 0 {
        assert!(
            Instant::now() < deadline,
            "dedicated workers must finish cleanup"
        );

        reschedule().await;
    }
}

/// Wait until `done` holds for the runner's blocking pool, polling again
/// after every other piece of work on the root's worker. Panics if it does not
/// hold within [`TEST_TIMEOUT`].
pub(super) async fn until_blocking(context: &Context, done: impl Fn(&blocking::State) -> bool) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    poll_fn(|cx| {
        if done(&context.shared.blocking.state()) {
            Poll::Ready(())
        } else {
            assert!(Instant::now() < deadline, "the blocking pool's state");
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// A receive of one byte on `fd`, without a deadline, registered on the current
/// worker, or handed through the proxy to the blocking I/O worker on a blocking
/// thread.
pub(super) fn register_recv(fd: Arc<OwnedFd>) -> Operation {
    Operation::register(Request::Recv(RecvRequest {
        fd,
        buf: IoBufMut::with_capacity(1),
        offset: 0,
        len: 1,
        exact: true,
        deadline: None,
    }))
}

/// The name of the current thread.
pub(super) fn thread_name() -> Option<String> {
    thread::current().name().map(str::to_string)
}

/// The context's fallible RNG methods never fail and draw from the system RNG,
/// so repeated draws differ and a fill overwrites its buffer.
#[test]
fn test_context_fallible_rng_supplies_entropy() {
    Runner::new(config()).start(|mut context| async move {
        // Four equal draws in a row are vanishingly unlikely from real entropy.
        let words: [u32; 4] = std::array::from_fn(|_| context.try_next_u32().unwrap());
        assert!(words.iter().any(|word| *word != words[0]));

        let words: [u64; 4] = std::array::from_fn(|_| context.try_next_u64().unwrap());
        assert!(words.iter().any(|word| *word != words[0]));

        // A fill replaces a known pattern.
        let mut bytes = [0x42; 32];
        context.try_fill_bytes(&mut bytes).unwrap();
        assert_ne!(bytes, [0x42; 32]);
    });
}

#[test]
fn test_config_validation_before_startup() {
    // The documented defaults are valid.
    let mut defaults = Config::default();
    assert_eq!(defaults.worker_threads(), NZUsize!(2));
    assert_eq!(defaults.max_blocking_threads().get(), 512);
    assert_eq!(defaults.min_blocking_threads(), 0);
    assert_eq!(
        defaults.blocking_keep_alive().get(),
        Duration::from_secs(10)
    );

    assert_eq!(defaults.global_queue_interval(), NZU32!(31));
    assert_eq!(defaults.storage_queue_depth(), NZU32!(1024));
    defaults.validate();

    let mut rounded = config().with_ring_size(NZU32!(3));
    rounded.validate();
    assert_eq!(rounded.ring_size(), NZU32!(4));

    // Rounding must not exceed the configured ring-size limit.
    for size in [NZU32!(32_769), NonZeroU32::MAX] {
        let mut invalid = config().with_ring_size(size);

        assert!(catch_unwind(AssertUnwindSafe(|| invalid.validate())).is_err());
    }

    // Check both timeout settings above the supported range.
    let too_long = NZDuration!(MAX_TIMEOUT + Duration::from_nanos(1));
    for mut invalid in [
        config().with_connect_timeout(too_long),
        config().with_read_write_timeout(too_long),
    ] {
        assert!(catch_unwind(AssertUnwindSafe(|| invalid.validate())).is_err());
    }

    let invalid_spinner = config().with_idle_spinner(SpinnerConfig {
        budget_us: 2,
        max_budget_us: 1,
        ..SpinnerConfig::default()
    });
    let invalid_workers = config().with_worker_threads(NZUsize!(MAX_WORKERS + 1));
    let invalid_blocking = config()
        .with_min_blocking_threads(2)
        .with_max_blocking_threads(NZU32!(1));

    for invalid in [
        config().with_read_write_timeout(too_long),
        invalid_spinner,
        invalid_workers,
        invalid_blocking,
    ] {
        let directory = invalid.storage_directory().clone();
        let called = AtomicBool::new(false);

        assert!(!directory.exists());
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                Runner::new(invalid).start(|_| {
                    called.store(true, Ordering::SeqCst);
                    async {}
                });
            }))
            .is_err()
        );

        // Invalid settings must fail before acquiring storage resources or
        // invoking user code.
        assert!(!called.load(Ordering::SeqCst));
        assert!(!directory.exists());
    }

    // The maximum supported timeout remains valid.
    let mut boundary = config()
        .with_connect_timeout(NZDuration!(MAX_TIMEOUT))
        .with_read_write_timeout(NZDuration!(MAX_TIMEOUT));
    boundary.validate();
}

#[test]
fn test_nested_same_directory_rejected_before_closure_and_outer_remains_usable() {
    let config = config();
    let directory = config.storage_directory().clone();
    Runner::new(config).start(|context| async move {
        let called = Arc::new(AtomicBool::new(false));
        let nested_called = called.clone();
        let rejected = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(Config::new().with_storage_directory(directory)).start(move |_| {
                nested_called.store(true, Ordering::SeqCst);
                async {}
            });
        }));

        assert!(rejected.is_err());
        assert!(!called.load(Ordering::SeqCst));

        // Rejection must leave the outer worker and its storage ownership intact.
        assert_eq!(
            context
                .child("after_rejection")
                .spawn(|_| async { 7 })
                .await
                .unwrap(),
            7
        );
        context.sleep(Duration::from_millis(1)).await;
    });

    assert!(Local::current().is_none());
}

#[test]
fn test_resolver_handles_numeric_hosts_and_invalid_input() {
    let escaped = Runner::new(config()).start(|context| async move {
        // Numeric hosts and embedded NUL avoid external DNS dependencies
        // while covering address families and the resolver error mapping.
        for host in ["127.0.0.1", "::1"] {
            assert_eq!(
                context.resolve(host).await.unwrap(),
                vec![host.parse::<IpAddr>().unwrap()]
            );
        }

        assert!(matches!(
            context.resolve("\0").await,
            Err(Error::ResolveFailed(_))
        ));
        context
    });

    assert!(matches!(
        block_on(escaped.resolve("127.0.0.1")),
        Err(Error::ResolveFailed(_))
    ));
}

#[test]
fn test_root_borrows_non_send_state_across_pending_poll() {
    let state = Rc::new(Cell::new(0));
    let text = String::from("borrowed root output");
    let origin = thread::current().id();

    let output = Runner::new(config()).start(|context| {
        let state = &state;
        let text = &text;

        async move {
            // Holding an Rc reference across suspension exercises both the
            // borrowed root lifetime and its lack of a Send requirement.
            context.sleep(Duration::from_millis(1)).await;
            assert_eq!(thread::current().id(), origin);
            state.set(state.get() + 1);
            text.as_str()
        }
    });

    assert_eq!(output, "borrowed root output");
    assert_eq!(state.get(), 1);
}

#[test]
fn test_root_self_wake_survives_pending_poll() {
    Runner::new(config()).start(|_| async move {
        let mut polls = 0;

        // Every pending poll relies on its own wake to be polled again.
        poll_fn(|cx| {
            polls += 1;
            if polls == 1000 {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;

        assert_eq!(polls, 1000);
    });
}

#[test]
fn test_root_constructor_panic_drops_unpolled_tasks_and_clears_scope() {
    let drops = Arc::new(AtomicUsize::new(0));
    let payload = DropCount(drops.clone());

    // Register a child during construction, then fail before either future polls.
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config()).start(move |context| -> Pending<()> {
            context.child("never_polled").spawn(move |_| async move {
                let _payload = payload;
                pending::<()>().await;
            });

            panic!("root constructor failed");
        });
    }));

    assert!(result.is_err());
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(Local::current().is_none());
    assert_eq!(Runner::new(config()).start(|_| async { 9 }), 9);
}

#[test]
fn test_root_poll_or_drop_panic_clears_scope() {
    /// Fail during polling or disposal, with exactly one panic in either case.
    struct FailingRoot {
        /// Choose polling failure instead of destruction failure.
        fail_poll: bool,
        /// Count root destruction even when its poll panics.
        drops: Arc<AtomicUsize>,
    }

    impl Future for FailingRoot {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<()> {
            assert!(!self.fail_poll, "primary root poll failure");
            Poll::Ready(())
        }
    }

    impl Drop for FailingRoot {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            assert!(self.fail_poll, "root destruction failure");
        }
    }

    for fail_poll in [false, true] {
        let drops = Arc::new(AtomicUsize::new(0));
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config()).start(|_| FailingRoot {
                fail_poll,
                drops: drops.clone(),
            });
        }));

        let panic = result.expect_err("root execution must fail the runner");
        assert_eq!(
            extract_panic_message(&*panic),
            if fail_poll {
                "primary root poll failure"
            } else {
                "root destruction failure"
            }
        );
        assert!(Local::current().is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn test_root_destruction_can_spawn_work_before_shutdown() {
    /// Ready root that publishes a task while its destructor still owns a context.
    struct Root {
        /// Context consumed by the destructor to register the child.
        context: Option<Context>,
        /// Whether spawning invoked the child's factory.
        invoked: Arc<AtomicBool>,
        /// Number of child captures disposed of before the runner returns.
        drops: Arc<AtomicUsize>,
    }

    impl Future for Root {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<()> {
            Poll::Ready(())
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let invoked = self.invoked.clone();
            let payload = DropCount(self.drops.clone());
            self.context.take().unwrap().spawn(move |_| {
                invoked.store(true, Ordering::SeqCst);
                async move {
                    let _payload = payload;
                    pending::<()>().await;
                }
            });
        }
    }

    for dedicated in [false, true] {
        let invoked = Arc::new(AtomicBool::new(false));
        let drops = Arc::new(AtomicUsize::new(0));

        Runner::new(config()).start(|context| {
            let context = context.child("root_drop");
            Root {
                context: Some(if dedicated {
                    context.dedicated()
                } else {
                    context
                }),
                invoked: invoked.clone(),
                drops: drops.clone(),
            }
        });

        // The root can still spawn during disposal. Shutdown must drain its child.
        assert!(invoked.load(Ordering::SeqCst));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(Local::current().is_none());
    }
}

#[test]
fn test_failure_queued_before_root_poll_interrupts_root() {
    // Publish during construction so the interrupt wrapper sees the failure
    // before the user's root future is polled.
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config()).start(|context| {
            context
                .shared
                .panicker
                .notify(Box::new("queued worker panic"));

            async { panic!("interrupted root must not be polled") }
        });
    }));

    assert_eq!(
        extract_panic_message(&*result.expect_err("queued failure must interrupt the root")),
        "queued worker panic"
    );
}

/// A task of every placement, including the unmodified default, spawns its
/// ordinary children on the pool, while its dedicated and blocking children
/// each get a worker of their own. A child of a configured context starts with
/// ordinary placement.
#[test]
fn test_execution_modes_share_ordinary_descendants() {
    // The only pool worker, worker zero, runs on the runner's thread.
    let ordinary = thread::current().id();
    Runner::new(config()).start(|context| async move {
        for mode in [
            None,
            Some(Execution::Shared(false)),
            Some(Execution::Dedicated),
            Some(Execution::Shared(true)),
        ] {
            // Wait for dedicated reservations from the previous round.
            until_dedicated(&context).await;
            let child = placed(context.child("mode"), mode);
            let parent = child
                .spawn(move |context| async move {
                    let parent = thread::current().id();

                    // Ordinary children run on the pool, here its only worker,
                    // even when their parent owns a dedicated or blocking worker.
                    for explicit in [false, true] {
                        let child = context.child("ordinary_child");
                        let child = if explicit { child.shared(false) } else { child };
                        assert_eq!(
                            child
                                .spawn(|_| async { thread::current().id() })
                                .await
                                .unwrap(),
                            ordinary
                        );
                    }

                    // Nested dedicated tasks each receive a separate worker.
                    for blocking in [false, true] {
                        let nested = context.child("dedicated");
                        let nested = if blocking {
                            nested.shared(true)
                        } else {
                            nested.dedicated()
                        };

                        nested
                            .spawn(move |context| async move {
                                // It runs apart from the pool and from its
                                // parent, and its own ordinary child runs on
                                // the pool.
                                assert_ne!(thread::current().id(), ordinary);
                                assert_ne!(thread::current().id(), parent);
                                assert_eq!(
                                    context
                                        .child("ordinary")
                                        .spawn(|_| async { thread::current().id() })
                                        .await
                                        .unwrap(),
                                    ordinary
                                );
                            })
                            .await
                            .unwrap();
                    }

                    // Spawning directly from the received context also starts
                    // with ordinary placement.
                    assert_eq!(
                        context
                            .spawn(|_| async { thread::current().id() })
                            .await
                            .unwrap(),
                        ordinary
                    );

                    parent
                })
                .await
                .unwrap();

            // Only the ordinary placements run the parent on the pool.
            assert_eq!(
                parent == ordinary,
                matches!(mode, None | Some(Execution::Shared(false)))
            );

            // Supervisor::child must reset placement on a configured context.
            assert_eq!(
                placed(context.child("configured"), mode)
                    .child("ordinary_child")
                    .spawn(|_| async { thread::current().id() })
                    .await
                    .unwrap(),
                ordinary
            );
        }
    });
}

#[test]
fn test_factories_execute_synchronously_on_the_caller() {
    let modes = [
        None,
        Some(Execution::Shared(false)),
        Some(Execution::Dedicated),
        Some(Execution::Shared(true)),
    ];

    for catch in [false, true] {
        Runner::new(config().with_catch_panics(catch)).start(|context| async move {
            for parent_mode in modes {
                placed(context.child("parent"), parent_mode)
                    .spawn(move |context| async move {
                        let caller = thread::current().id();

                        for mode in modes {
                            let invoked = Arc::new(AtomicBool::new(false));
                            let observed = invoked.clone();

                            // Construction must finish on the caller before spawn
                            // returns, independent of the future's placement.
                            let handle = placed(context.child("factory"), mode).spawn(move |_| {
                                assert_eq!(thread::current().id(), caller);
                                invoked.store(true, Ordering::SeqCst);
                                async {}
                            });

                            assert!(observed.load(Ordering::SeqCst));
                            handle.await.unwrap();

                            // Constructor panics also belong to the caller, which
                            // must remain usable after catching the failure.
                            let result = catch_unwind(AssertUnwindSafe(|| {
                                placed(context.child("panic"), mode).spawn(|_| -> Ready<()> {
                                    panic!("task constructor failed");
                                })
                            }));

                            assert!(result.is_err());
                            assert_eq!(
                                context
                                    .child("sibling")
                                    .spawn(|_| async { 7 })
                                    .await
                                    .unwrap(),
                                7
                            );
                        }
                    })
                    .await
                    .unwrap();
            }
        });
    }
}

#[test]
fn test_dedicated_and_blocking_parents_can_wait_for_ordinary_descendants() {
    let ordinary = thread::current().id();
    Runner::new(config()).start(|context| async move {
        for blocking in [false, true] {
            let parent = context.child("parent");
            let parent = if blocking {
                parent.shared(true)
            } else {
                parent.dedicated()
            };
            parent
                .spawn(move |context| async move {
                    assert_ne!(thread::current().id(), ordinary);
                    for explicit in [false, true] {
                        let (sender, receiver) = mpsc::channel();
                        let child = context.child("child");
                        let child = if explicit { child.shared(false) } else { child };
                        child.spawn(move |_| async move {
                            sender.send(thread::current().id()).unwrap();
                        });

                        // The root awaits this parent asynchronously, leaving
                        // worker zero free to run the child while the parent's
                        // thread blocks.
                        assert_eq!(receiver.recv_timeout(TEST_TIMEOUT).unwrap(), ordinary);
                    }
                })
                .await
                .unwrap();
        }
    });
}

#[test]
fn test_foreign_context_can_spawn_await_and_abort_ordinary_work() {
    let ordinary = thread::current().id();
    Runner::new(config()).start(|context| async move {
        let remote = context.child("foreign");
        let (finished, completion) = oneshot::channel();
        let foreign = thread::spawn(move || {
            let executed = block_on(
                remote
                    .child("owned")
                    .spawn(|_| async { thread::current().id() }),
            )
            .unwrap();
            assert_eq!(executed, ordinary);

            let aborted = remote.child("aborted").spawn(|_| pending::<()>());
            aborted.abort();
            assert!(block_on(aborted).is_err());

            finished.send(()).unwrap();
        });

        // Keep the root polling while the foreign thread blocks on its handles.
        completion.await.unwrap();
        foreign.join().unwrap();
    });
}

/// An aborted context refuses a spawn in every placement without invoking its
/// factory, drops the factory's captures, and holds no dedicated or blocking
/// reservation afterward.
#[test]
fn test_aborted_context_skips_factories_for_every_placement() {
    Runner::new(config()).start(|context| async move {
        // Abort the root's subtree, so every child created below starts
        // aborted.
        context.tree.abort();

        for execution in [
            Execution::Shared(false),
            Execution::Dedicated,
            Execution::Shared(true),
        ] {
            // The factory's capture counts its destruction.
            let drops = Arc::new(AtomicUsize::new(0));
            let payload = DropCount(drops.clone());
            let mut refused = context.child("refused");
            refused.execution = execution;
            let handle = refused.spawn(move |_| -> Ready<()> {
                let _payload = payload;
                panic!("an aborted context must not invoke its factory");
            });

            // The handle resolves closed at once and the capture is dropped.
            assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }

        // No refused spawn left a reservation behind.
        assert_eq!(context.shared.dedicated.state().live, 0);
        assert_eq!(context.shared.blocking.state().reservations, 0);
    });
}

/// A closed task set refuses an ordinary spawn, from a worker or from a foreign
/// thread, without invoking its factory, and drops the factory's captures.
#[test]
fn test_closed_task_set_skips_local_and_foreign_factories() {
    for foreign in [false, true] {
        Runner::new(config()).start(|context| async move {
            // Close only the set, leaving the worker and the global queue open,
            // so the refusal comes from the spawn's check of the set.
            context.shared.tasks.close();

            // Spawn from the worker's thread and from another thread.
            let drops = Arc::new(AtomicUsize::new(0));
            let payload = DropCount(drops.clone());
            let spawn = move || {
                context.spawn(move |_| -> Ready<()> {
                    let _payload = payload;
                    panic!("a closed task set must not invoke its factory");
                })
            };

            let handle = if foreign {
                thread::spawn(spawn).join().unwrap()
            } else {
                spawn()
            };

            // The handle resolves closed at once and the capture is dropped.
            assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        });
    }
}

/// A closed dedicated gate refuses a dedicated spawn, and a closed blocking
/// pool a blocking spawn, without invoking the factory or leaving a
/// reservation, while supervision stays open. Closing the gate leaves the
/// blocking pool open.
#[test]
fn test_closed_gate_and_blocking_pool_skip_factories() {
    Runner::new(config()).start(|context| async move {
        // Leave supervision open so the refusal must come from the dedicated
        // gate and then from the blocking pool.
        context.shared.dedicated.close();
        let dedicated_drops = Arc::new(AtomicUsize::new(0));
        let dedicated_payload = DropCount(dedicated_drops.clone());
        let dedicated =
            context
                .child("refused_dedicated")
                .dedicated()
                .spawn(move |_| -> Ready<()> {
                    let _payload = dedicated_payload;
                    panic!("a closed dedicated gate must not invoke its factory");
                });

        // The dedicated spawn resolves closed at once, drops its capture, and
        // holds no live worker.
        assert!(matches!(dedicated.now_or_never(), Some(Err(Error::Closed))));
        assert_eq!(dedicated_drops.load(Ordering::SeqCst), 1);
        assert_eq!(context.shared.dedicated.state().live, 0);

        // Closing the dedicated gate does not close the blocking pool.
        assert_eq!(
            context
                .child("open_blocking")
                .shared(true)
                .spawn(|_| async { 7 })
                .await
                .unwrap(),
            7
        );

        // Close the blocking pool once that task has released its reservation.
        until_blocking(&context, |state| state.reservations == 0).await;
        context.shared.blocking.close();
        let blocking_drops = Arc::new(AtomicUsize::new(0));
        let blocking_payload = DropCount(blocking_drops.clone());
        let blocking =
            context
                .child("refused_blocking")
                .shared(true)
                .spawn(move |_| -> Ready<()> {
                    let _payload = blocking_payload;
                    panic!("a closed blocking pool must not invoke its factory");
                });

        // The blocking spawn is refused the same way and holds no reservation.
        assert!(matches!(blocking.now_or_never(), Some(Err(Error::Closed))));
        assert_eq!(blocking_drops.load(Ordering::SeqCst), 1);
        assert_eq!(context.shared.blocking.state().reservations, 0);
    });
}

#[test]
fn test_shutdown_does_not_wait_for_an_unpublished_ordinary_factory() {
    let drops = Arc::new(AtomicUsize::new(0));
    let polled = Arc::new(AtomicBool::new(false));
    let payload = DropCount(drops.clone());
    let future_polled = polled.clone();
    let (release, released) = mpsc::channel();

    let publisher = Runner::new(config()).start(|context| async move {
        let (entered, entering) = oneshot::channel();
        let publisher = thread::spawn(move || {
            context.child("foreign").spawn(move |_| {
                entered.send(()).unwrap();
                released.recv_timeout(TEST_TIMEOUT).unwrap();
                async move {
                    let _payload = payload;
                    future_polled.store(true, Ordering::Relaxed);
                }
            })
        });

        entering.await.unwrap();
        publisher
    });

    // Shutdown completed while the foreign factory still owns its captures.
    // Its subsequent publication must dispose of the future without polling it.
    assert_eq!(drops.load(Ordering::Relaxed), 0);
    release.send(()).unwrap();
    let handle = publisher.join().unwrap();

    assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    assert!(!polled.load(Ordering::Relaxed));
}

/// A dedicated or blocking spawn holds its reservation from before its factory
/// runs until the refused launch disposes of the future, so shutdown waits for
/// a foreign factory that is still constructing the future after the gate or
/// pool closed. The future is then dropped without a poll.
#[test]
fn test_reservation_covers_factory_construction_through_shutdown() {
    /// Signal, while ordinary tasks are destroyed, that the dedicated gate and
    /// the blocking pool have closed.
    struct Closing(mpsc::Sender<()>);

    impl Drop for Closing {
        fn drop(&mut self) {
            self.0.send(()).unwrap();
        }
    }

    for execution in [Execution::Dedicated, Execution::Shared(true)] {
        let drops = Arc::new(AtomicUsize::new(0));
        let polled = Arc::new(AtomicBool::new(false));
        let payload = DropCount(drops.clone());
        let future_polled = polled.clone();
        // The root hands out the gate, the pool and the publisher thread.
        // `closing` reports shutdown and `release` unblocks the factory.
        let (metadata, received) = mpsc::channel();
        let (closing, closed) = mpsc::channel();
        let (release, released) = mpsc::channel();

        let (runner, waiting) = spawn_waiter(move || {
            Runner::new(config()).start(|context| async move {
                // Ordinary task disposal follows the closure of the dedicated
                // gate and the blocking pool. Its signal observes shutdown
                // without depending on root Drop ordering.
                let closing = Closing(closing);
                context
                    .child("shutdown_witness")
                    .spawn(move |_| async move {
                        let _closing = closing;
                        pending::<()>().await;
                    });

                let dedicated = context.shared.dedicated.clone();
                let blocking = context.shared.blocking.clone();
                let (entered, entering) = oneshot::channel();
                let mut child = context.child("foreign");
                child.execution = execution;

                // The foreign factory reports that it runs, then blocks until
                // released.
                let publisher = thread::spawn(move || {
                    child.spawn(move |_| {
                        entered.send(()).unwrap();
                        released.recv_timeout(TEST_TIMEOUT).unwrap();
                        async move {
                            let _payload = payload;
                            future_polled.store(true, Ordering::Relaxed);
                        }
                    })
                });

                entering.await.unwrap();
                metadata.send((dedicated, blocking, publisher)).unwrap();
            });
        });

        // The dedicated gate or blocking pool is closed while the foreign
        // factory remains blocked.
        let (dedicated, blocking, publisher) = received.recv_timeout(TEST_TIMEOUT).unwrap();
        closed.recv_timeout(TEST_TIMEOUT).unwrap();
        if matches!(execution, Execution::Dedicated) {
            assert!(dedicated.state().closed);
            assert_eq!(dedicated.state().live, 1);
        } else {
            assert!(blocking.state().closed);
            assert_eq!(blocking.state().reservations, 1);
        }

        // Shutdown waits for the reservation while the factory still owns its
        // captures.
        waiting
            .recv_timeout(TEST_TIMEOUT)
            .expect("shutdown must wait for the reservation");

        assert_eq!(drops.load(Ordering::Relaxed), 0);

        // The reservation covers construction through the refused launch and
        // its disposal.
        release.send(()).unwrap();
        let handle = publisher.join().unwrap();
        runner.join().unwrap();

        // The launch was refused and the future dropped unpolled, and no
        // reservation or blocking thread remains.
        assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        assert_eq!(dedicated.state().live, 0);
        assert_eq!(blocking.state().reservations, 0);
        assert_eq!(blocking.state().threads, 0);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(!polled.load(Ordering::Relaxed));
    }
}

#[test]
fn test_ordinary_spawn_refused_between_close_and_abort() {
    for catch in [false, true] {
        for panic_on_drop in [false, true] {
            Runner::new(config().with_catch_panics(catch))
                .start(|context| async move {
                    refuse_launch(
                        context.child("refused"),
                        context.child("sibling"),
                        panic_on_drop,
                        None,
                        move |_| assert!(context.shared.tasks.is_closed()),
                    )
                    .await
                })
                .check();
        }
    }
}

#[test]
fn test_factory_panic_finishes_metrics_and_releases_reservation() {
    for catch in [false, true] {
        Runner::new(config().with_catch_panics(catch)).start(|context| async move {
            for execution in [
                Execution::Shared(false),
                Execution::Dedicated,
                Execution::Shared(true),
            ] {
                let dedicated = context.shared.dedicated.clone();
                let blocking = context.shared.blocking.clone();
                let mut child = context.child("panicking_factory");
                child.execution = execution;
                let label = Label::task(child.name.clone(), execution);
                let metrics = &context.shared.metrics;
                let running = metrics.tasks_running.get_or_create(&label).clone();
                let spawned = metrics.tasks_spawned.get_or_create(&label).clone();
                let factory_running = running.clone();

                let result = catch_unwind(AssertUnwindSafe(|| {
                    child.spawn(move |_| -> Ready<()> {
                        // Reserved factories retain their reservation without holding its lock.
                        assert_eq!(
                            dedicated.state().live,
                            usize::from(matches!(execution, Execution::Dedicated))
                        );
                        assert_eq!(
                            blocking.state().reservations,
                            usize::from(matches!(execution, Execution::Shared(true)))
                        );
                        assert_eq!(factory_running.get(), 1);
                        panic!("factory failed");
                    })
                }));

                // Factory panics reach the caller under either task-panic policy.
                let panic = result.err().expect("factory panic must reach its caller");
                assert_eq!(panic.downcast_ref::<&str>(), Some(&"factory failed"));

                // Keep the attempted spawn counted, but finish its running metric immediately.
                assert_eq!(spawned.get(), 1);
                assert_eq!(running.get(), 0);
                assert_eq!(context.shared.dedicated.state().live, 0);
                assert_eq!(context.shared.blocking.state().reservations, 0);

                assert_eq!(
                    context
                        .child("sibling")
                        .spawn(|_| async { 7 })
                        .await
                        .unwrap(),
                    7
                );
            }
        });
    }
}

#[test]
fn test_retained_descendant_context_is_closed_before_parent_result() {
    Runner::new(config()).start(|context| async move {
        let retained = context
            .child("parent")
            .spawn(|context| async move { context.child("retained") })
            .await
            .unwrap();
        let invoked = Arc::new(AtomicBool::new(false));
        let called = invoked.clone();
        let result = retained
            .spawn(move |_| {
                called.store(true, Ordering::SeqCst);
                async {}
            })
            .await;

        assert!(matches!(result, Err(Error::Closed)));
        assert!(!invoked.load(Ordering::SeqCst));

        // Check that the parent metric exists so an empty match cannot pass.
        let metrics = context.encode();
        let parent_metrics: Vec<_> = metrics
            .lines()
            .filter(|line| line.starts_with("runtime_tasks_running{") && line.contains("parent"))
            .collect();
        assert!(!parent_metrics.is_empty());
        assert!(parent_metrics.iter().all(|line| line.ends_with(" 0")));
    });
}

#[test]
fn test_dedicated_and_blocking_parents_cancel_ordinary_and_dedicated_children() {
    for blocking in [false, true] {
        Runner::new(config()).start(|context| async move {
            let parent = context.child("parent");
            let parent = if blocking {
                parent.shared(true)
            } else {
                parent.dedicated()
            };
            let descendants = parent
                .spawn(|context| async move {
                    let ordinary = context.child("ordinary").spawn(|_| pending::<()>());
                    let dedicated = context
                        .child("dedicated")
                        .dedicated()
                        .spawn(|_| pending::<()>());
                    [ordinary, dedicated]
                })
                .await
                .unwrap();

            for descendant in descendants {
                assert!(matches!(descendant.await, Err(Error::Closed)));
            }

            assert_eq!(
                context
                    .child("sibling")
                    .spawn(|_| async { 7 })
                    .await
                    .unwrap(),
                7
            );
        });
    }
}

#[test]
fn test_root_shutdown_cancels_descendants_across_workers() {
    let handles = Runner::new(config()).start(|context| async move {
        let (published, descendants) = oneshot::channel();
        let parent = context
            .child("parent")
            .dedicated()
            .spawn(|context| async move {
                let local = context.child("local").spawn(|_| pending::<()>());
                let remote = context
                    .child("remote")
                    .shared(true)
                    .spawn(|_| pending::<()>());
                assert!(published.send([local, remote]).is_ok());
                pending::<()>().await;
            });
        let [local, remote] = descendants.await.unwrap();
        [parent, local, remote]
    });

    for handle in handles {
        assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
    }
}

#[test]
fn test_runtime_threads_are_named() {
    /// A waker that records the name of the thread that wakes it.
    struct NameOnWake(Mutex<Option<Option<String>>>);

    impl Wake for NameOnWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.lock().get_or_insert_with(thread_name);
        }
    }

    let caller = thread_name();
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        // Worker zero runs on the runner's thread and keeps its name.
        assert_eq!(thread_name(), caller);
        let (pool, _) = spawn_elsewhere(&context, async { thread_name() });
        assert_eq!(pool.await.unwrap().as_deref(), Some("iou-pool-1"));

        let dedicated = context
            .child("dedicated")
            .dedicated()
            .spawn(|_| async { thread_name() })
            .await
            .unwrap();

        assert_eq!(dedicated.as_deref(), Some("iou-dedicated"));

        // The blocking I/O worker wakes the receive's waker on its thread.
        let (blocking, io) = context
            .child("blocking")
            .shared(true)
            .spawn(|_| async {
                let (socket, mut peer) = UnixStream::pair().unwrap();
                socket.set_nonblocking(true).unwrap();
                let mut recv = register_recv(Arc::new(socket.into()));
                let waker = Arc::new(NameOnWake(Mutex::new(None)));
                let polled =
                    Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker.clone().into()));
                assert!(polled.is_pending());
                peer.write_all(b"x").unwrap();
                spin_until(|| waker.0.lock().is_some(), "the wake");
                let io = waker.0.lock().take().unwrap();
                (thread_name(), io)
            })
            .await
            .unwrap();

        assert_eq!(blocking.as_deref(), Some("iou-block-0"));
        assert_eq!(io.as_deref(), Some("iou-block-io"));

        let (first, second) = context.strategy(NZUsize!(2)).join(thread_name, thread_name);

        for name in [first, second] {
            assert!(name.unwrap().starts_with("iou-rayon-"));
        }
    });
}

/// `fail_runner` contains panicking destruction of a secondary failure
/// payload and still wakes worker zero.
#[test]
fn test_fail_runner_contains_secondary_failure_destruction_and_wakes_root() {
    let (failures, _panicked) = Panicker::new(false);
    failures.notify(Box::new("first"));
    let (pool, _parkers) = Pool::new(1);
    let drops = Arc::new(AtomicUsize::new(0));
    let panic = Box::new(PanicPayload {
        drops: drops.clone(),
        panics: true,
    });

    fail_runner(&failures, &pool, panic);
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    assert!(pool.mailbox(0).has_mail());
}

#[rstest::rstest]
#[case::io(false)]
#[case::timer(true)]
fn test_worker_closure_wakes_shared_observers_before_forwarding(#[case] timer: bool) {
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    for cancel in [false, true] {
        Runner::new(config()).start(|context| async move {
            // Both registrations stay pending until their dedicated worker closes.
            let mut future = if timer {
                let sleep = context.sleep(Duration::from_secs(60));
                async move {
                    sleep.await;
                    Ok(())
                }
                .boxed()
            } else {
                let mut listener = context.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
                async move { listener.accept().await.map(|_| ()) }.boxed()
            };

            // Hold the first inner poll open so another Shared clone can register
            // its waker without polling the operation or forwarding its observer.
            let (entered, ready) = oneshot::channel();
            let mut entered = Some(entered);
            let (release, wait) = mpsc::channel();
            let polls = Arc::new(AtomicUsize::new(0));
            let inner_polls = polls.clone();
            let mut shared = poll_fn(move |cx| {
                inner_polls.fetch_add(1, Ordering::Relaxed);
                let result = future.as_mut().poll(cx);

                // Disconnection releases the gate if the observing task fails.
                if let Some(entered) = entered.take() {
                    assert!(result.is_pending());
                    entered.send(()).unwrap();
                    let _ = wait.recv_timeout(TEST_TIMEOUT);
                }
                result
            })
            .boxed()
            .shared();

            // The source worker exits after its first poll, once the gate is released.
            let mut source = shared.clone();
            let task = context
                .child("source")
                .dedicated()
                .spawn(move |_| async move {
                    assert!(futures::poll!(&mut source).is_pending());
                });
            ready.await.unwrap();

            // Register a second observer while Shared's poll lock is held. Count
            // notifications independently so a wake cannot cause another inner poll.
            let counter = Arc::new(Counter(AtomicUsize::new(0)));
            let waker = std::task::Waker::from(counter.clone());
            assert!(
                shared
                    .poll_unpin(&mut std::task::Context::from_waker(&waker))
                    .is_pending()
            );
            assert_eq!(polls.load(Ordering::Relaxed), 1);
            assert_eq!(counter.0.load(Ordering::Relaxed), 0);

            // In the cancellation case, dropping the external clone removes its waker.
            // Source exit then drops the last Shared clone and must complete worker cleanup.
            let mut observer = (!cancel).then_some(shared);
            release.send(()).unwrap();
            task.await.unwrap();

            // Task completion can precede the dedicated worker's cleanup. Wait
            // for its reservation, released after that cleanup, before
            // inspecting notifications.
            until_dedicated(&context).await;

            // A surviving observer must be notified of closure and observe it on its next poll.
            if let Some(observer) = &mut observer {
                assert!(
                    counter.0.load(Ordering::Relaxed) > 0,
                    "worker closure lost observer wake: timer={timer}"
                );

                // I/O reports closure as an error. Sleep cannot complete before
                // its deadline.
                let result = catch_unwind(AssertUnwindSafe(|| {
                    observer.poll_unpin(&mut std::task::Context::from_waker(&waker))
                }));
                if timer {
                    assert!(result.is_err());
                } else {
                    assert!(matches!(result.unwrap(), Poll::Ready(Err(_))));
                }
            } else {
                // Shared removed this clone's waker before the source was released.
                assert_eq!(counter.0.load(Ordering::Relaxed), 0);
            }
        });
    }
}

#[test]
fn test_creation_failure_destroys_payload_before_releasing_its_reservation() {
    for (dedicated, panic_on_drop) in [(false, false), (false, true), (true, false), (true, true)] {
        Runner::new(config()).start(|context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (owner, key) = if dedicated {
                (
                    ReservationOwner::Dedicated(context.shared.dedicated.clone()),
                    FaultKey::Dedicated(Arc::downgrade(&context.shared.dedicated)),
                )
            } else {
                (
                    ReservationOwner::Blocking(context.shared.blocking.clone()),
                    FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
                )
            };
            let payload = RejectedPayload {
                owner,
                drops: drops.clone(),
                panic_on_drop,
            };
            let _fault = inject_worker_fault(key, WorkerFault::Launch);
            let result = catch_unwind(AssertUnwindSafe(|| {
                let child = context.child("failed_launch");
                let child = if dedicated {
                    child.dedicated()
                } else {
                    child.shared(true)
                };

                drop(child.spawn(move |_| payload));
            }));

            assert!(result.is_err());
            assert_eq!(drops.load(Ordering::SeqCst), 1);

            // The failed creation left no reservation, slot, number, or queued
            // task.
            assert_eq!(context.shared.dedicated.state().live, 0);
            let state = context.shared.blocking.state();
            assert_eq!(state.reservations, 0);
            assert_eq!((state.slots, state.threads, state.queue.len()), (0, 0, 0));
            assert!(state.numbers.iter().all(|taken| !taken));
        });
    }
}

#[test]
fn test_launch_failure_destroys_reentrant_payload_after_unlocking() {
    /// Spawn into the same placement again from the destructor of a capture
    /// whose launch failed.
    struct ReentrantDrop {
        /// Context consumed by the nested spawn.
        context: Option<Context>,
        /// Whether the nested spawn targets the dedicated gate.
        dedicated: bool,
        /// Number of rejected captures destroyed.
        drops: Arc<AtomicUsize>,
    }

    impl Drop for ReentrantDrop {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            let context = self.context.take().unwrap();
            let context = if self.dedicated {
                context.dedicated()
            } else {
                context.shared(true)
            };
            context.spawn(|_| async {});
        }
    }

    for dedicated in [false, true] {
        let drops = Arc::new(AtomicUsize::new(0));
        let observed = drops.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config()).start(move |context| async move {
                let payload = ReentrantDrop {
                    context: Some(context.child("reentrant")),
                    dedicated,
                    drops,
                };

                let key = if dedicated {
                    FaultKey::Dedicated(Arc::downgrade(&context.shared.dedicated))
                } else {
                    FaultKey::Blocking(Arc::downgrade(&context.shared.blocking))
                };
                let _fault = inject_worker_fault(key, WorkerFault::Launch);
                let child = context.child("failed_launch");
                let child = if dedicated {
                    child.dedicated()
                } else {
                    child.shared(true)
                };

                child.spawn(move |_| async move {
                    let _payload = payload;
                });
            });
        }));

        let panic = result.expect_err("thread creation failure must panic in its caller");
        assert!(extract_panic_message(&*panic).contains("failed to spawn thread"));
        assert_eq!(observed.load(Ordering::SeqCst), 1);
    }
}

/// When worker zero fails to start, the runner fails without calling the root
/// builder and destroys the builder outside any unwind, so its captures are not
/// dropped during a panic.
#[test]
fn test_startup_failure_drops_the_root_builder_outside_any_unwind() {
    // Record the thread's unwind state when the unbuilt root is destroyed.
    let state = Arc::new(Mutex::new(None));
    let observer = UnwindObserver(state.clone());

    // Fail worker zero before the root builder runs.
    FAIL_STARTUP.set(true);
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config()).start(move |_| async move {
            drop(observer);
        });
    }));

    // The startup failure fails the runner, and the builder was destroyed
    // outside any unwind.
    let panic = result.expect_err("native startup failure must fail the runner");
    assert!(
        extract_panic_message(&*panic).contains("injected native worker initialization failure")
    );
    assert_eq!(*state.lock(), Some(false));
}

/// A native worker that fails to start is reported through the panic hook
/// exactly once, whichever worker fails and whether task panics are caught.
/// The panic hook is process-wide, so each case runs in a child process of
/// this test binary, started through its libtest command line, and the test
/// counts the error in the child's standard error.
#[test]
fn test_startup_failure_is_reported_once() {
    // In a child process, run the requested case only.
    if let Ok(case) = env::var(STARTUP_FAILURE_CASE) {
        run_startup_failure_case(&case);
        return;
    }

    // Test names omit the crate from the module path.
    let (_, module) = module_path!().split_once("::").unwrap();
    let name = format!("{module}::test_startup_failure_is_reported_once");
    for case in [
        "worker_zero",
        "pool_worker",
        "blocking_io",
        "dedicated",
        "dedicated_caught",
    ] {
        let output = Command::new(env::current_exe().unwrap())
            .args([name.as_str(), "--exact", "--nocapture"])
            .env(STARTUP_FAILURE_CASE, case)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        // The child ran the case, which passed.
        assert!(output.status.success(), "{case}: {stdout}{stderr}");
        assert!(stdout.contains("1 passed"), "{case}: {stdout}");

        // The panic hook printed the startup error once.
        assert_eq!(
            stderr
                .matches("failed to create native io_uring worker")
                .count(),
            1,
            "{case}: {stderr}"
        );
    }
}

#[test]
fn test_service_error_preserves_completions_before_cleanup() {
    let (socket, mut peer) = UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.write_all(b"x").unwrap();
    let request = Request::Recv(RecvRequest {
        fd: Arc::new(socket.into()),
        buf: IoBufMut::with_capacity(1),
        offset: 0,
        len: 1,
        exact: true,
        deadline: None,
    });
    let retained = Arc::new(Mutex::new(None));
    let operation = retained.clone();

    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config()).start(|_| async move {
            *operation.lock() = Some(Operation::register(request));
            let _fault = fail_after_completion(Local::current().unwrap().borrow().driver());

            // Keep the observer alive beyond root destruction so cleanup must
            // preserve its terminal resources before closing local observation.
            poll_fn(|cx| {
                assert!(
                    Pin::new(operation.lock().as_mut().unwrap())
                        .poll(cx)
                        .is_pending()
                );
                Poll::<()>::Pending
            })
            .await;
        });
    }));

    let panic = result.expect_err("injected service failure must fail the runner");
    let message = extract_panic_message(&*panic);
    assert!(message.contains("io_uring driver service failed"));
    assert!(message.contains("injected service failure after completion"));

    // The escaped future can be destroyed after its worker has closed.
    drop(retained);
}

/// A panic from a cancelled task's destructor is contained in every placement
/// and under either task panic policy. The handle resolves closed, a retained
/// descendant context is closed before it does, and the runner keeps running
/// tasks.
#[test]
fn test_cancelled_task_disposal_is_contained() {
    for catch in [false, true] {
        for execution in [
            Execution::default(),
            Execution::Dedicated,
            Execution::Shared(true),
        ] {
            // The task's guard counts its destruction and then panics.
            let drops = Arc::new(AtomicUsize::new(0));
            let task_drops = drops.clone();

            Runner::new(config().with_catch_panics(catch)).start(|context| async move {
                let child = context.child("cancelled");
                let child = match execution {
                    Execution::Dedicated => child.dedicated(),
                    Execution::Shared(blocking) => child.shared(blocking),
                };

                // The task hands out a descendant context once its guard is in
                // place.
                let (started, ready) = oneshot::channel();
                let handle = child.spawn(|context| async move {
                    let _guard = PanickingDrop(task_drops);
                    assert!(started.send(context.child("retained")).is_ok());
                    pending::<()>().await;
                });

                // Abort after the task has installed its guard. The panic
                // comes from cancellation, regardless of user-poll policy.
                let retained = ready.await.unwrap();
                handle.abort();
                assert!(matches!(handle.await, Err(Error::Closed)));

                // Disposal must close the supervision subtree before the
                // parent handle resolves, even when destruction panics.
                let invoked = Arc::new(AtomicBool::new(false));
                let factory_invoked = invoked.clone();
                let result = retained
                    .spawn(move |_| {
                        factory_invoked.store(true, Ordering::Relaxed);
                        async {}
                    })
                    .await;

                assert!(
                    !invoked.load(Ordering::Relaxed),
                    "cancelled descendant invoked its spawn factory"
                );

                assert!(matches!(result, Err(Error::Closed)));

                // The runner still runs new tasks after the contained panic.
                context.child("survivor").spawn(|_| async {}).await.unwrap();
            });

            // The guard was destroyed exactly once.
            assert_eq!(drops.load(Ordering::Relaxed), 1);
        }
    }
}

/// Shutdown aborts the supervision tree and finishes the running-task metric
/// before it destroys any task future, whether the task was never polled, still
/// queued from another thread, or suspended, with one worker or two. Each
/// handle then resolves closed.
#[test]
fn test_shutdown_cancels_tasks_before_destruction() {
    /// Inspect supervision and metrics when the user future is destroyed.
    struct Cleanup {
        /// Total future destructions, including those before a first poll.
        drops: Arc<AtomicUsize>,
        /// Destructions that observed closed supervision and zero running
        /// tasks.
        cancelled: Arc<AtomicUsize>,
        /// Running-task metric updated by the execution wrapper.
        gauge: raw::Gauge,
        /// Retained descendant used to probe whether the supervision tree is
        /// closed.
        descendant: Arc<Tree>,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            // Record ordering without panicking inside the task disposal
            // boundary.
            if self.gauge.get() == 0 && Tree::child(&self.descendant).1 {
                self.cancelled.fetch_add(1, Ordering::Relaxed);
            }
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How far the ordinary tasks progress before the root returns with one
    /// worker. A second worker can also poll the tasks the first leaves queued.
    #[derive(Clone, Copy, Debug)]
    enum Placement {
        /// Registered locally but never polled.
        Local,
        /// Registered from another thread, with its first runnable still in
        /// the global queue.
        Foreign,
        /// Polled once and suspended before shutdown.
        Pending,
    }

    for workers in [1, 2] {
        for placement in [Placement::Local, Placement::Foreign, Placement::Pending] {
            let drops = Arc::new(AtomicUsize::new(0));
            let cancelled = Arc::new(AtomicUsize::new(0));
            let gauge = raw::Gauge::default();
            let cfg = config().with_worker_threads(NZUsize!(workers));
            let handles = Runner::new(cfg).start(|context| {
                // The stop releases peer workers to drain the task set.
                if workers > 1 {
                    let pool = context.shared.pool.clone();
                    BEFORE_ABORT.with(|slot| {
                        *slot.borrow_mut() = Some(Box::new(move || {
                            assert!(!pool.is_stopped(), "the pool stopped before tree abort");

                            // A poll racing tree abort can drop the parent
                            // before cancellation reaches its descendant.
                            spin_until(
                                || is_waiting(&pool, 1),
                                "the peer must finish polling before tree abort",
                            );
                        }));
                    });
                }

                let drops = &drops;
                let cancelled = &cancelled;
                let gauge = &gauge;

                async move {
                    // Build both wrappers directly so a shared gauge can check
                    // that the whole subtree is cancelled before either future
                    // is destroyed.
                    let tree = Tree::child(&context.tree).0;
                    let descendant = Tree::child(&tree).0;
                    let mut handles = Vec::new();
                    let mut receivers = Vec::new();

                    for tree in [tree, descendant.clone()] {
                        let cleanup = Cleanup {
                            drops: drops.clone(),
                            cancelled: cancelled.clone(),
                            gauge: gauge.clone(),
                            descendant: descendant.clone(),
                        };

                        let (started, ready) = oneshot::channel();
                        let (future, handle) = Handle::init(
                            async move {
                                let _cleanup = cleanup;
                                let _ = started.send(());
                                pending::<()>().await;
                            },
                            MetricHandle::new(gauge.clone()),
                            context.shared.panicker.clone(),
                            tree,
                        );

                        // A foreign registration leaves the first runnable in
                        // the global queue.
                        let shared = context.shared.clone();
                        let pool = Arc::downgrade(&shared.pool);
                        if matches!(placement, Placement::Foreign) {
                            thread::spawn(move || {
                                assert!(Task::register(future, &shared.tasks, pool).is_ok())
                            })
                            .join()
                            .unwrap();
                        } else {
                            assert!(Task::register(future, &shared.tasks, pool).is_ok());
                        }

                        handles.push(handle);
                        receivers.push(ready);
                    }

                    // Only this case waits for the futures to reach their
                    // suspension point.
                    if matches!(placement, Placement::Pending) {
                        for ready in receivers {
                            ready.await.unwrap();
                        }
                    }

                    handles
                }
            });

            // Both futures saw the cancelled subtree and the finished metric
            // when destroyed, and both handles resolve closed.
            let case = format!("workers={workers} placement={placement:?}");
            assert_eq!(drops.load(Ordering::Relaxed), 2, "{case}");
            assert_eq!(cancelled.load(Ordering::Relaxed), 2, "{case}");
            assert_eq!(gauge.get(), 0, "{case}");

            for handle in handles {
                assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
            }
        }
    }
}

/// A foreign spawn's task joins the set before a worker takes the first
/// runnable, and leaves it on completion.
#[test]
fn test_foreign_spawn_joins_the_task_set_before_its_worker_runs() {
    Runner::new(config()).start(|context| async move {
        // Only the runner's service task is registered.
        assert_eq!(context.shared.tasks.live(), 1);

        // The root has not yielded, so no worker has taken the first runnable
        // from the global queue, yet the set already retains the task.
        let remote = context.child("foreign");
        let handle = thread::spawn(move || remote.spawn(|_| async {}))
            .join()
            .unwrap();
        assert_eq!(context.shared.tasks.live(), 2);

        // Completion on the worker removes it again.
        handle.await.unwrap();
        assert_eq!(context.shared.tasks.live(), 1);
    });
}

/// A spawn the task set refuses after its factory ran is disposed of on its
/// caller, on the worker's thread and on another thread.
#[test]
fn test_spawn_refused_by_the_closed_task_set_is_disposed_on_its_caller() {
    /// Record the thread that drops a future.
    struct ThreadDrop(Arc<Mutex<Vec<thread::ThreadId>>>);

    impl Drop for ThreadDrop {
        fn drop(&mut self) {
            self.0.lock().push(thread::current().id());
        }
    }

    for foreign in [false, true] {
        let drops = Arc::new(Mutex::new(Vec::new()));
        Runner::new(config()).start(|context| {
            let drops = drops.clone();
            async move {
                let shared = context.shared.clone();
                let spawner = context.child("refused");
                let spawn = move || {
                    let payload = ThreadDrop(drops.clone());
                    let handle = spawner.spawn(move |context| {
                        // Close the set while the factory runs, as the worker
                        // can when it begins closing, so only registration
                        // can refuse the task.
                        context.shared.tasks.close();
                        async move {
                            let _payload = payload;
                            pending::<()>().await;
                        }
                    });

                    // The factory ran, and the caller disposed of the future
                    // before spawn returned.
                    assert!(shared.tasks.is_closed());
                    assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
                    assert_eq!(*drops.lock(), [thread::current().id()]);
                };
                if foreign {
                    thread::spawn(spawn).join().unwrap();
                } else {
                    spawn();
                }
            }
        });
        assert_eq!(drops.lock().len(), 1, "foreign={foreign}");
    }
}

/// Worker zero closes its I/O before shutdown waits for dedicated tasks, so a
/// dedicated task's destructor can wait for the closure of a receive that the
/// root keeps registered on worker zero.
#[test]
fn test_dedicated_destructor_can_wait_for_pool_io_closure() {
    let (done, observed) = mpsc::channel();
    let kept = Runner::new(config()).start(|context| async move {
        // The dedicated task's guard waits, when destroyed, for the receive's
        // closure wake and reports whether it came.
        let (wake, woken) = mpsc::channel();
        let (started, starting) = oneshot::channel();
        context
            .child("dedicated")
            .dedicated()
            .spawn(move |_| async move {
                let _guard = AwaitClosure { woken, done };
                started.send(()).unwrap();
                pending::<()>().await;
            });

        starting.await.unwrap();

        // Keep a silent receive past the root, so only worker zero closing its
        // own I/O wakes the observer.
        let (socket, peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut recv = register_recv(Arc::new(socket.into()));
        let signal = waker(Arc::new(ClosureWake(Mutex::new(Some(wake)))));
        assert!(
            recv.poll_unpin(&mut TaskContext::from_waker(&signal))
                .is_pending()
        );

        (recv, peer)
    });

    // The destructor ran during shutdown, while the receive was still kept, so
    // only worker zero's closure can have woken it.
    drop(kept);
    assert!(
        observed.recv_timeout(TEST_TIMEOUT).unwrap(),
        "the dedicated destructor must observe the receive's closure"
    );
}

/// Shutdown waits for a dedicated or blocking reservation that a foreign thread
/// still holds after the root has finished, and a task panic that thread
/// publishes before releasing it does not replace the root's result, whether
/// the root returned or failed.
#[test]
fn test_shutdown_waits_for_reservations_without_observing_late_panics() {
    /// Signal the end of root execution before letting a late failure publish.
    struct RootWithLatePublisher {
        /// Notify the publisher when root destruction begins.
        dropped: Option<mpsc::Sender<()>>,
        /// Whether the root has its own failure that must remain authoritative.
        fail: bool,
    }

    impl Future for RootWithLatePublisher {
        type Output = u8;

        fn poll(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<Self::Output> {
            assert!(!self.fail, "primary root failure");
            Poll::Ready(7)
        }
    }

    impl Drop for RootWithLatePublisher {
        fn drop(&mut self) {
            self.dropped.take().unwrap().send(()).unwrap();
        }
    }

    for blocking in [false, true] {
        for root_fails in [false, true] {
            let (metadata, received) = mpsc::channel();
            let (publishing, publication) = mpsc::channel();
            let (release, released) = mpsc::channel();

            let (runner, waiting) = spawn_waiter(move || {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    Runner::new(config().with_catch_panics(false)).start(move |context| {
                        // Take a reservation that only the publisher thread
                        // releases.
                        let (owner, release_reservation): (
                            ReservationOwner,
                            Box<dyn FnOnce() + Send>,
                        ) = if blocking {
                            let pool = context.shared.blocking.clone();
                            let reservation = pool.reserve().unwrap();
                            (
                                ReservationOwner::Blocking(pool),
                                Box::new(move || drop(reservation)),
                            )
                        } else {
                            let gate = context.shared.dedicated.clone();
                            let reservation = gate.reserve().unwrap();
                            (
                                ReservationOwner::Dedicated(gate),
                                Box::new(move || drop(reservation)),
                            )
                        };

                        let panicker = context.shared.panicker.clone();
                        let (dropped, root_dropped) = mpsc::channel();
                        let publisher = thread::spawn(move || {
                            // Root destruction ends execution. Shutdown still
                            // waits for this publisher to release its
                            // reservation.
                            root_dropped.recv_timeout(TEST_TIMEOUT).unwrap();
                            publishing.send(()).unwrap();
                            released.recv_timeout(TEST_TIMEOUT).unwrap();
                            panicker.notify(Box::new("delayed worker failure"));
                            release_reservation();
                        });

                        metadata.send((owner, publisher)).unwrap();

                        RootWithLatePublisher {
                            dropped: Some(dropped),
                            fail: root_fails,
                        }
                    })
                }));

                result.map_err(|panic| extract_panic_message(&*panic))
            });

            // The root is finished, but its runner must wait for the late
            // publisher.
            let (owner, publisher) = received.recv_timeout(TEST_TIMEOUT).unwrap();
            publication.recv_timeout(TEST_TIMEOUT).unwrap();
            assert_eq!(owner.count(), 1);
            waiting
                .recv_timeout(TEST_TIMEOUT)
                .expect("shutdown must wait for the reservation");

            // Publish after root execution ends. It must not replace the root
            // result.
            release.send(()).unwrap();
            publisher.join().unwrap();

            assert_eq!(
                runner.join().unwrap(),
                if root_fails {
                    Err("primary root failure".into())
                } else {
                    Ok(7)
                }
            );

            // Shutdown returned only after the publisher released its
            // reservation.
            assert_eq!(owner.count(), 0);
        }
    }
}

#[test]
fn test_ready_future_destructor_closes_handle_and_leaves_runner_usable() {
    /// Complete on the first poll, then fail before the wrapper can publish success.
    struct ReadyDrop {
        /// Count polls to reject any attempt to resume the completed future.
        polls: Arc<AtomicUsize>,
        /// Count disposal despite its panic.
        drops: Arc<AtomicUsize>,
    }

    impl Future for ReadyDrop {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<()> {
            assert_eq!(self.polls.fetch_add(1, Ordering::SeqCst), 0);
            Poll::Ready(())
        }
    }

    impl Drop for ReadyDrop {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            panic!("ready future destructor failed");
        }
    }

    for catch in [false, true] {
        for dedicated in [false, true] {
            let polls = Arc::new(AtomicUsize::new(0));
            let drops = Arc::new(AtomicUsize::new(0));
            let future = ReadyDrop {
                polls: polls.clone(),
                drops: drops.clone(),
            };

            Runner::new(config().with_catch_panics(catch)).start(|context| async move {
                let child = context.child("ready_drop");
                let child = if dedicated { child.dedicated() } else { child };

                // Disposal escapes the shared wrapper's user-poll boundary
                // before it publishes a result. Task disposal remains contained.
                let result = child.spawn(move |_| future).await;
                assert!(matches!(result, Err(Error::Closed)));

                context.child("survivor").spawn(|_| async {}).await.unwrap();
            });

            assert_eq!(polls.load(Ordering::SeqCst), 1);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn test_callback_generated_work_prevents_parking() {
    /// Progress produced only when the final deferred destructor runs.
    enum Work {
        /// Make the current task ready and wake its existing registration.
        Wake(Waker, Arc<AtomicBool>),
        /// Register a child that publishes readiness through a channel.
        Spawn(Context, oneshot::Sender<()>),
    }

    /// Chain deferred destructors before generating runnable work.
    struct Callback {
        /// Number of further deferred batches to create before producing work.
        remaining: usize,
        /// Action transferred down the chain and consumed by the final destructor.
        work: Option<Work>,
    }

    // The destructor performs the callback, which Waker::noop cannot model.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for Callback {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for Callback {
        fn drop(&mut self) {
            let work = self.work.take().unwrap();
            if self.remaining != 0 {
                Local::current()
                    .unwrap()
                    .borrow_mut()
                    .defer_drop(Waker::from(Arc::new(Self {
                        remaining: self.remaining - 1,
                        work: Some(work),
                    })));
                return;
            }

            match work {
                Work::Wake(waker, ready) => {
                    ready.store(true, Ordering::SeqCst);
                    waker.wake();
                }
                Work::Spawn(context, sender) => {
                    context.spawn(|_| async move {
                        sender.send(()).unwrap();
                    });
                }
            }
        }
    }

    for spinner in [SpinnerConfig::disabled(), SpinnerConfig::default()] {
        for spawn in [false, true] {
            for remaining in [0, 2] {
                Runner::new(config().with_idle_spinner(spinner.clone())).start(
                    |context| async move {
                        let _park = forbid_park();
                        let (sender, mut receiver) = oneshot::channel();
                        let mut sender = Some(sender);
                        let ready = Arc::new(AtomicBool::new(false));
                        let mut queued = false;

                        poll_fn(|cx| {
                            if !queued {
                                queued = true;
                                let work = if spawn {
                                    Work::Spawn(
                                        context.child("callback_work"),
                                        sender.take().unwrap(),
                                    )
                                } else {
                                    Work::Wake(cx.waker().clone(), ready.clone())
                                };
                                let local = Local::current().unwrap();
                                let mut local = local.borrow_mut();

                                // Longer chains leave a fresh batch after both normal
                                // callback passes. All progress is local to this worker.
                                local.defer_drop(Waker::from(Arc::new(Callback {
                                    remaining,
                                    work: Some(work),
                                })));
                            }

                            if spawn {
                                Pin::new(&mut receiver).poll(cx).map(Result::unwrap)
                            } else if ready.load(Ordering::SeqCst) {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        })
                        .await;
                    },
                );
            }
        }
    }
}

/// A callback in cleanup's drain can drop a sleep registered on another
/// worker's open timers, which releases that sleep's waker into the same
/// callback batch. Cleanup must run such a batch before waiting for retained
/// I/O, which here is a sync waiting for a durability permit that only the
/// last waker in a chain of such releases frees.
#[test]
fn test_cleanup_runs_released_wakers_before_waiting_for_retained_io() {
    /// A waker that drops its sleep when destroyed.
    struct DropSleep(
        /// The sleep to drop, taken once by the destructor.
        Mutex<Option<Sleep>>,
    );

    // This waker owns a destructor, which Waker::noop cannot model.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for DropSleep {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for DropSleep {
        fn drop(&mut self) {
            drop(self.0.lock().take());
        }
    }

    /// A waker that releases a durability permit when destroyed.
    struct ReleasePermit {
        /// The held durability permit, taken once by the destructor.
        permit: Arc<Mutex<Option<OwnedAsyncMutexGuard<()>>>>,
        /// Set when the destructor runs, before the permit is released.
        released: Arc<AtomicBool>,
    }

    // This waker owns a destructor, which Waker::noop cannot model.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for ReleasePermit {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for ReleasePermit {
        fn drop(&mut self) {
            self.released.store(true, Ordering::SeqCst);
            drop(self.permit.lock().take());
        }
    }

    // Hold the file's durability permit, so a sync on it waits until a waker
    // or the watchdog releases it.
    let (directory, file) = make_file("cleanup_released_wakers");
    let permit = Arc::new(Mutex::new(Some(
        file.gate().clone().try_lock_owned().unwrap(),
    )));
    let released = Arc::new(AtomicBool::new(false));
    let waited = Runner::new(config().with_worker_threads(NZUsize!(1))).start(|context| {
        let shared = context.shared;
        async {
            // Two sleeps wait on worker zero's timers. Dropping the first
            // releases a waker that drops the second, whose waker releases the
            // permit.
            let last = Waker::from(Arc::new(ReleasePermit {
                permit: permit.clone(),
                released: released.clone(),
            }));

            let mut second = Sleep::new(Duration::from_secs(60));
            assert!(
                Pin::new(&mut second)
                    .poll(&mut TaskContext::from_waker(&last))
                    .is_pending()
            );

            drop(last);
            let middle = Waker::from(Arc::new(DropSleep(Mutex::new(Some(second)))));
            let mut first = Sleep::new(Duration::from_secs(60));
            assert!(
                Pin::new(&mut first)
                    .poll(&mut TaskContext::from_waker(&middle))
                    .is_pending()
            );

            drop(middle);

            // A solo worker on another thread retains a sync that waits for the
            // permit, then cleans up with the first sleep's drop in its
            // callback batch.
            let file = file.clone();
            let permit = permit.clone();
            let released = released.clone();
            thread::spawn(move || {
                let (mut worker, output) = Worker::run(
                    shared,
                    Role::Solo,
                    Parker::new(),
                    None,
                    || async {
                        Local::current()
                            .unwrap()
                            .borrow_mut()
                            .admit(Request::Sync(SyncRequest::new(file)), Observer::Orphaned);
                    },
                    None,
                )
                .unwrap();

                assert!(output.is_some());

                // Queue the ring wait against a fresh observation and run the
                // startup task work, so the only wake left for a blocking wait
                // is the permit's release.
                worker.service(false);
                let seen = worker.parker.observe();
                let parked =
                    worker
                        .local
                        .borrow_mut()
                        .park(&worker.parker, seen, Some(Instant::now()));
                parked.unwrap();
                worker.service(false);

                {
                    let local = worker.local.borrow();
                    let driver = local.driver();
                    assert!(!driver.is_empty());
                    assert!(!driver.has_pending_submissions());
                }

                worker
                    .local
                    .borrow_mut()
                    .defer_drop(Waker::from(Arc::new(DropSleep(Mutex::new(Some(first))))));

                // Without the release, cleanup would wait for the sync forever.
                // Free the permit after a generous delay so a failure ends.
                let watchdog = thread::spawn(move || {
                    let deadline = Instant::now() + TEST_TIMEOUT;

                    while !released.load(Ordering::SeqCst) {
                        if Instant::now() >= deadline {
                            drop(permit.lock().take());
                            return false;
                        }

                        thread::sleep(Duration::from_millis(1));
                    }

                    true
                });

                worker.cleanup();

                assert!(worker.take_panic().is_none());
                watchdog.join().unwrap()
            })
            .join()
            .unwrap()
        }
    });

    // Remove the file, then check that a released waker, not the watchdog,
    // freed the permit.
    drop(file);
    fs::remove_dir_all(directory).unwrap();
    assert!(waited, "cleanup waited before running released wakers");
}

#[test]
fn test_final_callbacks_finish_before_tls_removal() {
    /// Observe disposal of a successful root result when shutdown fails.
    #[derive(Debug)]
    struct Output(Arc<AtomicUsize>);

    impl Drop for Output {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("root output drop panic");
        }
    }

    /// Observe final timer disposal through the registered waker's destructor.
    struct Callback(Arc<AtomicUsize>);

    // This waker owns a reentrant destructor, which Waker::noop cannot model.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for Callback {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for Callback {
        fn drop(&mut self) {
            let local = Local::current().expect("callback ran after TLS removal");
            assert!(local.try_borrow_mut().unwrap().is_closing());

            // Public callbacks cannot register another timer on a closed worker.
            let mut sleep = Sleep::new(Duration::from_secs(60));
            let panic = catch_unwind(AssertUnwindSafe(|| {
                Pin::new(&mut sleep).poll(&mut TaskContext::from_waker(Waker::noop()))
            }))
            .expect_err("sleep must reject polling after worker closure");
            assert_eq!(
                extract_panic_message(&*panic),
                "io_uring sleep polled after its worker closed"
            );

            // The outer assertion must observe successful validation even when
            // the runtime contains this callback's deliberate secondary panic.
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("terminal callback panic");
        }
    }

    for root_panics in [true, false] {
        let drops = Arc::new(AtomicUsize::new(0));
        let observed = drops.clone();
        let output_drops = Arc::new(AtomicUsize::new(0));
        let observed_output = output_drops.clone();
        let mut escaped = None;
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config()).start(|_| async {
                let mut sleep = Sleep::new(Duration::from_secs(60));
                let waker = Waker::from(Arc::new(Callback(drops)));
                assert!(
                    Pin::new(&mut sleep)
                        .poll(&mut TaskContext::from_waker(&waker))
                        .is_pending()
                );
                drop(waker);
                escaped = Some(sleep);
                if root_panics {
                    panic!("primary root panic");
                }
                Output(output_drops)
            })
        }));

        assert_eq!(
            extract_panic_message(&*result.unwrap_err()),
            if root_panics {
                "primary root panic"
            } else {
                "terminal callback panic"
            }
        );
        assert_eq!(observed.load(Ordering::SeqCst), 1);
        assert_eq!(
            observed_output.load(Ordering::SeqCst),
            usize::from(!root_panics)
        );
        drop(escaped);
    }
}

#[test]
fn test_finished_worker_tls_can_wait_for_live_root_work() {
    /// Spawn onto the live root after the worker has finished runtime cleanup.
    struct OnExit {
        /// Ordinary context retained until native TLS destruction.
        context: Option<Context>,
        /// Tell the root that its task was registered from TLS destruction.
        entered: Option<oneshot::Sender<()>>,
        /// Keep the ordinary task pending until the root permits completion.
        release: Option<oneshot::Receiver<()>>,
        /// Tell the root that the TLS destructor's blocking wait completed.
        done: Option<oneshot::Sender<()>>,
    }

    impl Drop for OnExit {
        fn drop(&mut self) {
            // Awaiting done_rx keeps the root, and so the task set, open during
            // TLS destruction. A panic escaping this TLS destructor would abort
            // the process.
            let context = self.context.take().unwrap();
            let release = self.release.take().unwrap();
            let handle = context.spawn(move |_| async move {
                release.await.unwrap();
            });
            self.entered.take().unwrap().send(()).unwrap();
            block_on(handle).unwrap();
            self.done.take().unwrap().send(()).unwrap();
        }
    }

    thread_local! {
        /// Destructor that outlives the worker's runtime scope.
        static EXIT: RefCell<Option<OnExit>> = const { RefCell::new(None) };
    }

    Runner::new(config()).start(|context| async move {
        let (entered, entered_rx) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let (done, done_rx) = oneshot::channel();
        let exit_context = context.child("tls_dependency");

        context
            .child("first_worker")
            .dedicated()
            .spawn(move |_| async move {
                EXIT.with(|slot| {
                    *slot.borrow_mut() = Some(OnExit {
                        context: Some(exit_context),
                        entered: Some(entered),
                        release: Some(release_rx),
                        done: Some(done),
                    });
                });
            })
            .await
            .unwrap();

        // The first worker's thread blocks in native TLS destruction, after its
        // reservation is released. Another worker can start while the root
        // releases the ordinary task.
        entered_rx.await.unwrap();
        let second = context
            .child("second_worker")
            .dedicated()
            .spawn(|_| async {});
        release.send(()).unwrap();
        second.await.unwrap();
        done_rx.await.unwrap();
    });
}

#[test]
fn test_foreign_tls_destructor_can_wake_after_current_key_destruction() {
    /// Wake after the runtime's current-worker TLS key becomes unavailable.
    struct OnExit {
        /// Live root waker retained past destruction of the current-worker key.
        waker: Waker,
        /// Report any contained panic to the still-running root.
        result: mpsc::Sender<bool>,
    }

    impl Drop for OnExit {
        fn drop(&mut self) {
            // Catch inside TLS destruction so a regression fails the test
            // instead of aborting the process with an escaping panic.
            let panicked = catch_unwind(AssertUnwindSafe(|| self.waker.wake_by_ref())).is_err();
            let _ = self.result.send(panicked);
        }
    }

    thread_local! {
        /// Initialized before CURRENT so it is destroyed after that key.
        static EXIT: RefCell<Option<OnExit>> = const { RefCell::new(None) };
    }

    let panicked = Runner::new(config()).start(|_| {
        poll_fn(|cx| {
            let waker = cx.waker().clone();
            let (result, received) = mpsc::channel();

            thread::spawn(move || {
                // Initialize user TLS first. The foreign wake initializes
                // CURRENT afterward, so CURRENT is destroyed before EXIT.
                EXIT.with(|slot| {
                    *slot.borrow_mut() = Some(OnExit {
                        waker: waker.clone(),
                        result,
                    });
                });
                waker.wake_by_ref();
            })
            .join()
            .unwrap();

            // Keep the owning runner alive through foreign TLS destruction.
            Poll::Ready(received.recv_timeout(TEST_TIMEOUT).unwrap())
        })
    });

    assert!(!panicked, "ordinary wake accessed destroyed runtime TLS");
}

/// A runner whose third pool worker, or whose blocking I/O worker, fails to
/// launch or to start fails without building its root, releases the shared
/// services and the workers that started, and leaves no task cell and a clean
/// idle state.
#[test]
fn test_partial_startup_failure_releases_all_workers() {
    let cases = [false, true]
        .map(|io| [false, true].map(|launch| [false, true].map(|catch| (io, launch, catch))));

    for (io, launch, catch) in cases.into_iter().flatten().flatten() {
        // Fail the blocking I/O worker or the third pool worker, at launch or
        // at startup.
        if io {
            BLOCKING_IO_FAIL.set(Some(launch));
        } else {
            POOL_FAIL_AT.set(Some((2, launch)));
        }

        // Record whether the builder ran, and whether its capture was destroyed
        // during an unwind.
        let called = Cell::new(false);
        let state = Arc::new(Mutex::new(None));
        let observer = UnwindObserver(state.clone());
        let cfg = config()
            .with_worker_threads(NZUsize!(4))
            .with_catch_panics(catch);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let called = &called;
            Runner::new(cfg).start(move |_| {
                drop(observer);
                called.set(true);
                async {}
            });
        }));

        // The runner fails with the injected error without calling the builder,
        // drops the builder outside an unwind, releases its shared services,
        // leaves no worker state on this thread, and frees every task cell.
        let panic = result.expect_err("partial startup must fail");
        assert!(extract_panic_message(&*panic).contains("injected"));
        assert!(!called.get());
        assert_eq!(*state.lock(), Some(false));
        assert!(POOL_SHARED.with(|slot| slot.borrow().upgrade().is_none()));
        assert!(Local::current().is_none());
        check_pool(POOL_KEPT.with(RefCell::take).expect("a pool must be kept"));
    }
}

/// Network and storage operations work from a worker other than worker zero. A
/// client on worker one pings a server task, stores the echo in a blob, and
/// reads it back.
#[test]
fn test_network_and_storage_on_multiple_workers() {
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        let mut listener = context.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, mut stream) = listener.accept().await.unwrap();
            let received = stream.recv(4).await.unwrap();
            assert_eq!(received.clone().coalesce().as_ref(), b"ping");
            sink.send(received).await.unwrap();
        });
        let (client, _) = spawn_elsewhere(&context, {
            let context = context.child("client");
            async move {
                let (mut sink, mut stream) = context.dial(address).await.unwrap();
                sink.send(b"ping".to_vec()).await.unwrap();
                let received = stream.recv(4).await.unwrap();
                let (blob, _) = context.open("multi", b"blob").await.unwrap();
                blob.write_at(0, received, WriteOptions::default())
                    .await
                    .unwrap();
                blob.sync().await.unwrap();
                let data = blob.read_at(0, 4, ReadOptions::default()).await.unwrap();
                assert_eq!(data.coalesce().as_ref(), b"ping");
            }
        });
        client.await.unwrap();
        server.await.unwrap();
    });
}

/// Shutdown completes the writes that tasks dropped while they were still
/// queued behind a one-slot ring, on the ring of each worker, so a second
/// runner reads back every byte.
#[test]
fn test_shutdown_drains_queued_writes_on_every_ring() {
    // Each worker's ring has a single slot, so later writes queue behind the
    // first.
    let directory = config().storage_directory().clone();
    let cfg = config()
        .with_worker_threads(NZUsize!(2))
        .with_ring_size(NZU32!(1))
        .with_storage_queue_depth(NZU32!(1))
        .with_storage_directory(directory.clone());

    Runner::new(cfg.clone()).start(|context| async move {
        for actor in 0_u8..4 {
            let write = {
                let context = context.child("writer");
                async move {
                    let (blob, _) = context.open("retained", &[actor]).await.unwrap();
                    for offset in 0..8 {
                        let write = blob.write_at(offset, vec![actor + 1], WriteOptions::default());
                        let mut write = pin!(write);

                        // Dropping a registered write retains its kernel work,
                        // including submissions queued behind the single slot.
                        let _ = futures::poll!(&mut write);
                    }

                    pending::<()>().await;
                }
            };

            // The first writer stays here, and the others start on worker one.
            if actor == 0 {
                context.child("writer").spawn(move |_| write);
            } else {
                let _ = spawn_elsewhere(&context, write);
            }
        }

        // The first writer runs once the root yields.
        reschedule().await;
    });

    // Shutdown completed every write, so a second runner over the same
    // directory reads back every byte.
    assert!(directory.join("retained").is_dir());
    Runner::new(cfg).start(|context| async move {
        for actor in 0_u8..4 {
            let (blob, size) = context.open("retained", &[actor]).await.unwrap();
            assert_eq!(size, 8);
            let data = blob.read_at(0, 8, ReadOptions::default()).await.unwrap();
            assert_eq!(data.coalesce().as_ref(), &[actor + 1; 8]);
        }
    });
}

/// A driver failure on another pool worker interrupts the root, before its
/// code resumes, even while task panics are caught. The pool still frees
/// every task cell and leaves a clean idle state.
#[test]
fn test_remote_driver_failure_interrupts_root_even_when_task_panics_are_caught() {
    let (socket, mut peer) = UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.write_all(b"x").unwrap();
    let request = Request::Recv(RecvRequest {
        fd: Arc::new(socket.into()),
        buf: IoBufMut::with_capacity(1),
        offset: 0,
        len: 1,
        exact: true,
        deadline: None,
    });
    let resumed = &AtomicBool::new(false);
    let kept = KeptPool::default();
    let keeper = kept.clone();
    let cfg = config()
        .with_worker_threads(NZUsize!(2))
        .with_catch_panics(true);
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(cfg).start(|context| async move {
            keeper.keep(&context);
            let _ = spawn_elsewhere(&context, async move {
                let _fault = fail_after_completion(Local::current().unwrap().borrow().driver());
                Operation::register(request).await.unwrap();
                pending::<()>().await;
            });

            // Nothing else wakes the root, so only the failure polls it
            // again, and that poll must end it before its code resumes.
            let mut yielded = false;
            poll_fn(|_| {
                if mem::replace(&mut yielded, true) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            resumed.store(true, Ordering::SeqCst);
        });
    }));
    let panic = result.expect_err("losing a pool worker must interrupt the root");
    assert!(extract_panic_message(&*panic).contains("injected service failure after completion"));
    assert!(
        !resumed.load(Ordering::SeqCst),
        "the root must not resume after the failure"
    );
    assert!(Local::current().is_none());
    kept.check();
}

/// A task registers a receive and a sleep on worker zero, then a wake from
/// another worker moves it there. Polled on that worker, both stay pending,
/// the receive through a forward from worker zero and the sleep in worker
/// zero's timers. Worker zero holds the registrations, and the receive's
/// result arrives through its forward.
#[test]
fn test_operation_and_sleep_follow_their_task_to_another_worker() {
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let (move_task, moved) = oneshot::channel::<()>();
        let (report_polls, polls_done) = oneshot::channel::<()>();

        // The task registers here, on worker zero, then waits for a wake.
        let mover = context.child("mover").spawn(move |context| async move {
            let registered = thread::current().id();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let mut recv = Operation::register(Request::Recv(RecvRequest {
                fd,
                buf: IoBufMut::with_capacity(1),
                offset: 0,
                len: 1,
                exact: true,
                deadline: None,
            }));
            let sleep = context.sleep(Duration::from_secs(3600));
            let mut sleep = pin!(sleep);
            assert!(futures::poll!(&mut recv).is_pending());
            assert!(futures::poll!(&mut sleep).is_pending());

            // The wake comes from the other worker, which polls this task,
            // forwards the receive from worker zero and polls the sleep in
            // worker zero's timers. The root writes to the peer only after
            // these polls, since a receive that completes before its forward
            // is polled may return its result immediately.
            moved.await.unwrap();
            let polled = thread::current().id();
            assert!(futures::poll!(&mut recv).is_pending());
            assert!(futures::poll!(&mut sleep).is_pending());
            report_polls.send(()).unwrap();
            let received = recv.await.unwrap();
            (registered, polled, received)
        });
        reschedule().await;

        let (waker, other) = spawn_elsewhere(&context, async move {
            move_task.send(()).unwrap();
        });
        waker.await.unwrap();
        polls_done.await.unwrap();
        peer.write_all(b"x").unwrap();

        let (registered, polled, received) = mover.await.unwrap();
        assert_eq!(registered, thread::current().id());
        assert_eq!(polled, other);
        assert!(matches!(received, RequestOutput::Recv(Ok((_, 1)))));
        drop(peer);
    });
}

/// A push into the global queue ends a spinning worker's spin through its
/// notification.
#[test]
fn test_push_ends_a_spin_through_its_notification() {
    let cfg = config()
        .with_worker_threads(NZUsize!(2))
        .with_idle_spinner(endless_spinner());
    Runner::new(cfg).start(|context| async move {
        let (_, other) = spawn_elsewhere(&context, async {});
        for _ in 0..20 {
            let (_, thread) = spawn_elsewhere(&context, async {});
            assert_eq!(thread, other);
        }
    });
}

/// An idle worker whose next timer falls within its spin budget parks until
/// the timer instead of spinning, since a timer does not notify the worker
/// and so cannot end a spin.
#[test]
fn test_idle_worker_parks_instead_of_spinning_near_its_timer() {
    let cfg = config()
        .with_worker_threads(NZUsize!(1))
        .with_idle_spinner(endless_spinner());
    Runner::new(cfg).start(|context| async move {
        // The root sleeps, leaving its worker idle with a deadline well within
        // the spin budget and nothing to notify it.
        let start = Instant::now();
        context.sleep(Duration::from_millis(10)).await;

        // A spin would have run for the whole budget, far past the timeout.
        assert!(start.elapsed() < TEST_TIMEOUT);
    });
}

/// A worker whose spin ended on a push's notification observes the sequence
/// again on its next turn, so once idle it can finish spinning and sleep on
/// its futex.
#[test]
fn test_spinning_worker_sleeps_after_a_notified_spin() {
    let spinner = SpinnerConfig {
        budget_us: 1_000,
        max_budget_us: 1_000,
        quick_wake_us: 1_000,
    };
    let cfg = config()
        .with_worker_threads(NZUsize!(2))
        .with_idle_spinner(spinner);
    Runner::new(cfg).start(|context| async move {
        let pool = context.shared.pool.clone();
        let (_, other) = spawn_elsewhere(&context, async {});
        for _ in 0..5 {
            let (_, thread) = spawn_elsewhere(&context, async {});
            assert_eq!(thread, other);
        }
        let deadline = Instant::now() + TEST_TIMEOUT;
        while !waiting(&pool.mailbox(1).unparker) {
            assert!(Instant::now() < deadline, "worker one must sleep");
            std::hint::spin_loop();
        }
    });
}

/// A worker applies at most [`BATCH_SIZE`] messages from its mailbox in a turn,
/// so a message queued behind a full batch waits for a later turn.
#[test]
fn test_worker_applies_at_most_a_batch_of_messages_per_turn() {
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        let pool = &context.shared.pool;

        // Hold worker one in a task while its mailbox fills.
        let (release, held) = mpsc::channel();
        let (_task, _) = spawn_elsewhere(&context, async move {
            held.recv_timeout(TEST_TIMEOUT).unwrap();
        });

        // Fill a batch with cancellations of a waiter no request has, then
        // queue a forward for that waiter behind them.
        let stale = stale_waiter();
        for _ in 0..BATCH_SIZE {
            assert!(pool.mailbox(1).send(Message::Cancel(stale)).is_ok());
        }

        let (forward, mut reply) = oneshot::channel();
        assert!(
            pool.mailbox(1)
                .send(Message::Forward(stale, forward))
                .is_ok()
        );

        // When worker one parks after applying its first batch, record whether
        // the forward is still unanswered and hand its reply back.
        let (checked, check) = oneshot::channel();
        on_next_park(pool, 1, ParkPoint::AfterMessages, move || {
            let pending = matches!(reply.try_recv(), Err(oneshot::error::TryRecvError::Empty));
            checked.send((pending, reply)).unwrap();
        });

        // Release worker one to apply its mail.
        release.send(()).unwrap();

        // The forward waited past the first batch.
        let (pending, reply) = check.await.unwrap();
        assert!(
            pending,
            "the forward exceeded the first turn's message budget"
        );

        // A later turn applies it, and no request has the waiter, so it reports
        // closure.
        assert!(matches!(reply.await, Ok(Err(Error::Closed))));
    });
}

/// A worker applies at most [`BATCH_SIZE`] messages a turn and takes a batch
/// only into an empty scratch. A batch that starts while the worker still
/// applies an earlier one notifies before the observation of the turn that
/// empties the scratch, so that turn sees no notification since. It must find
/// the batch through the mail flag before it parks, on its futex or in its
/// io_uring wait, since no later send to that mailbox notifies.
#[test]
fn test_batch_started_during_a_long_batch_is_taken_before_parking() {
    for in_ring in [false, true] {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let pool = context.shared.pool.clone();
            let (_, _peer) = occupy_worker_one(&context, in_ring);
            let stale = stale_waiter();

            // Hold worker one inside a poll while a batch one message longer
            // than a turn's share queues in its mailbox.
            let (release, held) = mpsc::channel::<()>();
            let _ = spawn_elsewhere(&context, async move {
                let _ = held.recv_timeout(TEST_TIMEOUT);
            });
            for _ in 0..=BATCH_SIZE {
                assert!(pool.mailbox(1).send(Message::Cancel(stale)).is_ok());
            }

            // Once worker one has taken that batch and applied its share,
            // start a second batch. Its notification precedes the observation
            // of the turn that applies the last message of the first.
            let (sender, mut receiver) = oneshot::channel();
            on_next_park(&pool, 1, ParkPoint::AfterMessages, {
                let pool = pool.clone();
                move || {
                    let mailbox = pool.mailbox(1);
                    assert!(!mailbox.has_mail(), "the first batch must be taken");
                    assert!(mailbox.send(Message::Forward(stale, sender)).is_ok());
                }
            });
            release.send(()).unwrap();

            // Worker one parks again only once it has answered the forward.
            spin_until(|| is_waiting(&pool, 1), "worker one must park again");
            let answered = receiver.try_recv().is_ok();

            // A worker that parked with the batch hears no later send to its
            // mailbox, the pool's stop included, so notify it before failing.
            pool.mailbox(1).unparker.unpark();
            spin_until(
                || !pool.mailbox(1).has_mail(),
                "worker one must take the second batch once notified",
            );
            assert!(answered, "worker one parked with a batch in its mailbox");
        });
    }
}

/// A pool claim moves the word without mail, so the turn it causes finishes
/// without the inbox lock that another thread holds through it and still
/// offers to defer kernel service to its wait, which its service does with a
/// receive in flight. The turn after a message takes the batch and services
/// the kernel at once.
#[test]
fn test_claim_without_mail_takes_nothing_and_keeps_kernel_service_deferred() {
    let [claim, mail] = claim_then_mail();

    // The claim's turn takes nothing and keeps the deferral.
    assert!(!claim.blocked, "a claim without mail took from the mailbox");
    assert!(claim.offered, "a claim without mail stopped the deferral");
    assert!(claim.deferred, "service ignored the offered deferral");

    // The message's turn takes the batch and services the kernel.
    assert!(!mail.mail, "the turn after a message left its batch");
    assert!(!mail.offered, "mail did not stop the deferral");
    assert!(!mail.deferred, "service deferred despite mail");
}

/// The drive loop observes the word before its service turn polls permit
/// acquisitions, so a permit released from another thread after that poll
/// moves the word after the observation. The worker then goes round and
/// polls the grant instead of waiting with it unpolled.
#[test]
fn test_permit_released_after_drive_service_is_polled_before_waiting() {
    let (directory, file) = make_file("drive_permit");
    let permit = file.gate().clone().try_lock_owned().unwrap();
    let rescued = Arc::new(AtomicBool::new(false));
    Runner::new(config()).start({
        let rescued = rescued.clone();
        move |context| async move {
            // At the end of the service turn that polls the sync's
            // acquisition, release the permit from another thread.
            let unparker = context.shared.pool.mailbox(0).unparker.clone();
            let (synced, progress) = mpsc::channel();
            let watchdog = Arc::new(Mutex::new(None));
            on_service_while_acquiring({
                let watchdog = watchdog.clone();
                move || {
                    thread::spawn(move || drop(permit)).join().unwrap();
                    *watchdog.lock() = Some(rescue_after(progress, unparker, rescued));
                }
            });

            // The sync finishes without the rescue.
            let result = start_sync(SyncRequest::new(file)).await.unwrap();
            assert!(result.is_ok());
            let _ = synced.send(());
            let watchdog = watchdog.lock().take();
            watchdog
                .expect("the sync must wait for its permit")
                .join()
                .unwrap();
        }
    });
    assert!(
        !rescued.load(Ordering::Relaxed),
        "the worker waited with a granted permit unpolled"
    );
    fs::remove_dir_all(directory).unwrap();
}

/// The cleanup loop observes the word before its service turn polls permit
/// acquisitions, so a permit released from another thread after that poll
/// moves the word after the observation. Cleanup then polls the grant and
/// finishes the sync instead of waiting in its ring with nothing in flight.
#[test]
fn test_permit_released_after_cleanup_service_is_polled_before_waiting() {
    let (directory, file) = make_file("cleanup_permit");
    let permit = file.gate().clone().try_lock_owned().unwrap();
    let rescued = Arc::new(AtomicBool::new(false));
    let (stopped, progress) = mpsc::channel();
    let watchdog = Arc::new(Mutex::new(None));
    Runner::new(config()).start(|context| {
        let unparker = context.shared.pool.mailbox(0).unparker.clone();
        let rescued = rescued.clone();
        let watchdog = watchdog.clone();
        async move {
            // Leave a sync without an observer waiting for its permit, so
            // cleanup must finish it.
            drop(start_sync(SyncRequest::new(file)));

            // The runner calls this after the drive loop ends and before
            // cleanup starts, so the first service turn after it that polls
            // the sync's acquisition is cleanup's. At the end of that turn,
            // release the permit from another thread.
            BEFORE_ABORT.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    on_service_while_acquiring(move || {
                        thread::spawn(move || drop(permit)).join().unwrap();
                        *watchdog.lock() = Some(rescue_after(progress, unparker, rescued));
                    });
                }));
            });
        }
    });

    // Cleanup finished the sync without the rescue.
    let _ = stopped.send(());
    let watchdog = watchdog.lock().take();
    watchdog
        .expect("cleanup must wait for the sync's permit")
        .join()
        .unwrap();
    assert!(
        !rescued.load(Ordering::Relaxed),
        "cleanup waited with a granted permit unpolled"
    );
    fs::remove_dir_all(directory).unwrap();
}

/// A task panic published while the root's state is destroyed is not observed,
/// since task panics interrupt only a running root.
#[test]
fn test_task_panic_during_root_destruction_is_not_observed() {
    /// A root, ready at once, that publishes a task panic when destroyed.
    struct PublishOnDrop(Option<Panicker>);

    impl Future for PublishOnDrop {
        type Output = u8;

        fn poll(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<u8> {
            Poll::Ready(7)
        }
    }

    impl Drop for PublishOnDrop {
        fn drop(&mut self) {
            self.0
                .take()
                .unwrap()
                .notify(Box::new("published during root destruction"));
        }
    }

    for workers in [1, 2] {
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(
                config()
                    .with_worker_threads(NZUsize!(workers))
                    .with_catch_panics(false),
            )
            .start(|context| PublishOnDrop(Some(context.shared.panicker.clone())))
        }));

        // The root's result stands, with one worker or two.
        assert_eq!(
            result.map_err(|panic| extract_panic_message(&*panic)),
            Ok(7)
        );
    }
}

/// Each pool worker contributes its pending requests to the aggregate gauge.
/// Completing one worker's requests removes only its share, and shutdown
/// returns the gauge to zero.
#[test]
fn test_pending_operations_gauge_returns_to_zero_across_workers() {
    // Two one-byte receives wait on each socket. The local peer stays silent,
    // so only the remote receives can complete.
    let (here, _local_peer) = UnixStream::pair().unwrap();
    let (there, mut remote_peer) = UnixStream::pair().unwrap();
    here.set_nonblocking(true).unwrap();
    there.set_nonblocking(true).unwrap();

    let shared =
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let here: Arc<OwnedFd> = Arc::new(here.into());
            let _first = register_recv(here.clone());
            let _second = register_recv(here);

            // Register the remote receives on worker one, and signal once that
            // worker has submitted them and is about to wait.
            let (remote_serviced, remote_service) = oneshot::channel();
            let (handle, _) = spawn_elsewhere(&context, async move {
                let there: Arc<OwnedFd> = Arc::new(there.into());
                let first = register_recv(there.clone());
                let second = register_recv(there);
                when_current_worker_waits(move || remote_serviced.send(()).unwrap());

                let (first, second) = futures::join!(first, second);
                assert!(matches!(first.unwrap(), RequestOutput::Recv(Ok((_, 1)))));
                assert!(matches!(second.unwrap(), RequestOutput::Recv(Ok((_, 1)))));
            });

            // Signal once worker zero has submitted its receives and is about
            // to wait, and unpark it so the root resumes.
            let (local_serviced, local_service) = oneshot::channel();
            let mailbox = context.shared.pool.mailbox(0).clone();
            when_current_worker_waits(move || {
                local_serviced.send(()).unwrap();
                mailbox.unparker.unpark();
            });

            local_service.await.unwrap();
            remote_service.await.unwrap();

            // All four receives count while pending.
            assert_eq!(context.shared.pending_operations.get(), 4);

            // Completing worker one's receives removes only its share.
            remote_peer.write_all(b"xy").unwrap();
            handle.await.unwrap();
            assert_eq!(context.shared.pending_operations.get(), 2);

            context.shared.clone()
        });

    // Shutdown released worker zero's pending receives.
    assert_eq!(shared.pending_operations.get(), 0);
}

/// A worker returns its search count before it runs callbacks, since callbacks
/// run user code. A kick claims worker one. It resumes holding the count the
/// kick took for it, with nothing to poll and an expired timer. The timer's
/// callback wakes two idle tasks into worker one's run queue and blocks until
/// worker two, parked, has run one of them. A count held across the callback
/// would keep worker two asleep.
#[test]
fn test_callback_waiting_for_a_stolen_task_makes_progress() {
    /// Hook worker one's next wait. Once the timer due at `expiry` has expired
    /// and worker two waits, the hook sets `kick` and blocks until a kick
    /// claims worker one. A wait before the timer is registered installs the
    /// hook again.
    fn arm(pool: Arc<Pool>, kick: Arc<AtomicBool>, expiry: Arc<Mutex<Option<Instant>>>) {
        on_next_park(&pool.clone(), 1, ParkPoint::BeforeWait, move || {
            let Some(expiry) = *expiry.lock() else {
                arm(pool, kick, expiry);
                return;
            };
            spin_until(|| Instant::now() >= expiry, "the timer must expire");
            spin_until(|| is_waiting(&pool, 2), "worker two must park");
            kick.store(true, Ordering::SeqCst);
            spin_until(|| !pool.idle().is_idle(1), "a kick must claim worker one");
        });
    }

    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let pool = context.shared.pool.clone();

        // Two tasks the callback wakes, and two the root wakes to kick.
        let woken = Recorded::spawn(&context, 2);
        let trigger = WakeAndWait::new(&woken);
        let mut senders = Vec::new();
        let mut kicked = Vec::new();
        for _ in 0..2 {
            let (sender, receiver) = oneshot::channel::<()>();
            senders.push(sender);
            kicked.push(context.child("kicked").spawn(move |_| async move {
                receiver.await.unwrap();
            }));
        }

        // Once every worker waits, every task is idle.
        every_worker_waits(&pool).await;

        // Worker one, about to wait once its timer is registered, lets its
        // timer expire, waits for worker two to park, then lets the root kick
        // and waits to be claimed.
        let kick = Arc::new(AtomicBool::new(false));
        let expiry = Arc::new(Mutex::new(None::<Instant>));
        arm(pool.clone(), kick.clone(), expiry.clone());

        // The lowest parked worker, worker one, starts a task that registers
        // the timer whose callback is the trigger.
        let (timer, _) = spawn_elsewhere(&context, {
            let sleep = context.child("sleep");
            let expiry = expiry.clone();
            let trigger = trigger.clone();
            async move {
                assert_eq!(thread::current().name(), Some("iou-pool-1"));
                let sleep = sleep.sleep(Duration::from_millis(20));
                let mut sleep = pin!(sleep);
                let waker = waker(trigger);
                assert!(
                    sleep
                        .as_mut()
                        .poll(&mut TaskContext::from_waker(&waker))
                        .is_pending()
                );
                *expiry.lock() = Some(Instant::now() + Duration::from_millis(25));
                drop(waker);
                pending::<()>().await;
            }
        });

        // The root kicks from this worker's run queue, then stays in its poll
        // until the callback has finished.
        spin_until(|| kick.load(Ordering::SeqCst), "worker one must park");
        for sender in senders {
            sender.send(()).unwrap();
        }
        spin_until(|| trigger.is_done(), "the callback must finish");
        for task in woken.tasks.into_iter().chain(kicked) {
            task.await.unwrap();
        }
        timer.abort();
    });
}

/// A worker a wake claimed returns the count it inherited before it polls its
/// root, so a kick from the root reaches a parked worker. Two foreign spawns
/// claim worker zero, parked, and then worker one. Worker one runs both and
/// parks again. Worker zero then resumes with only its root to poll. The root
/// wakes two idle tasks into its run queue and blocks until another worker has
/// run one.
#[test]
fn test_root_poll_returns_an_inherited_count() {
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        let pool = context.shared.pool.clone();
        let woken = Recorded::spawn(&context, 2);

        // Once every worker waits, both tasks are idle.
        every_worker_waits(&pool).await;
        let root_waker = poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;

        // Once worker zero is published, the first foreign spawn claims it and
        // the second claims worker one. Worker one runs both, and once it has
        // parked again, the hook makes the root ready, so worker zero resumes
        // claimed with nothing but its root to poll.
        let foreign_ran = Arc::new(AtomicUsize::new(0));
        on_next_park(&pool, 0, ParkPoint::BeforeWait, {
            let pool = pool.clone();
            let context = context.child("foreign");
            let foreign_ran = foreign_ran.clone();
            move || {
                thread::spawn({
                    let foreign_ran = foreign_ran.clone();
                    move || {
                        for _ in 0..2 {
                            let foreign_ran = foreign_ran.clone();
                            context.child("spawned").spawn(move |_| async move {
                                foreign_ran.fetch_add(1, Ordering::SeqCst);
                            });
                        }
                    }
                })
                .join()
                .unwrap();
                assert!(
                    !pool.idle().is_idle(0),
                    "the first push must claim worker zero"
                );
                spin_until(
                    || foreign_ran.load(Ordering::SeqCst) == 2,
                    "worker one must run the foreign spawns",
                );
                spin_until(|| is_waiting(&pool, 1), "worker one must park again");
                root_waker.wake_by_ref();
            }
        });

        // The root waits here until the hook makes it ready.
        let mut yielded = false;
        poll_fn(|_| {
            if mem::replace(&mut yielded, true) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;

        // Wake both tasks into this worker's run queue, then stay in the
        // root's poll until another worker has run one.
        woken.wake();
        spin_until(
            || woken.ran() != 0,
            "a parked worker must take the backlog behind the root's poll",
        );
        for task in woken.tasks {
            task.await.unwrap();
        }
    });
}

/// A worker that unwinds while published as idle withdraws its publication
/// before it destroys its root, so a kick from the root's destructor wakes a
/// parked worker and cannot claim the unwinding worker itself.
#[test]
fn test_root_destructor_after_an_unwind_while_published_wakes_a_parked_worker() {
    assert!(
        root_destructor_after_an_unwind_at(ParkPoint::BeforeWait),
        "the root's destructor must wake a parked worker"
    );
}

/// A worker that unwinds while it holds the search count of a search that
/// found nothing returns the count before it destroys its root, so a kick from
/// the root's destructor reaches a parked worker.
#[test]
fn test_root_destructor_after_an_unwind_while_searching_wakes_a_parked_worker() {
    assert!(
        root_destructor_after_an_unwind_at(ParkPoint::BeforeIdle),
        "the root's destructor must wake a parked worker"
    );
}

/// A worker going round again with a message pending returns its search count
/// before the catch-up service's callbacks run.
#[test]
fn test_catch_up_callbacks_after_going_round_run_with_no_search_count() {
    catch_up_callback_after_the_count_returns(CatchUp::GoRound);
}

/// A worker going round again because a deadline has passed returns its search
/// count before the catch-up service's callbacks run.
#[test]
fn test_catch_up_callbacks_after_an_expired_deadline_run_with_no_search_count() {
    catch_up_callback_after_the_count_returns(CatchUp::Deadline);
}

/// A worker whose search before parking took work returns its search count
/// before the catch-up service's callbacks run.
#[test]
fn test_catch_up_callbacks_after_a_search_finds_work_run_with_no_search_count() {
    catch_up_callback_after_the_count_returns(CatchUp::AfterSearch);
}

/// A worker whose io_uring wait a notification refuses runs the kernel service
/// its turn deferred to that wait, with that service's callbacks, before it
/// polls again, and a callback that fails the worker then ends its drive
/// without another poll.
///
/// The root holds a receive in the only worker's io_uring ring, so the turn
/// after its first poll defers kernel service. Just before the worker waits, a
/// hook registers a timer, already due, notifies the worker's word and makes
/// the root ready. No peer can rescue the timer, so only the catch-up service
/// of the refused wait can fire it before the root's next poll.
#[rstest::rstest]
#[case::callback_runs(false)]
#[case::callback_fails(true)]
fn test_refused_wait_catches_up_before_the_next_poll(#[case] fail: bool) {
    let fired = Arc::new(CatchUpWake {
        ran: AtomicBool::new(false),
        fail,
    });

    // Whether the callback had run at every root poll after the first.
    let repolls = Arc::new(Mutex::new(Vec::new()));
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (fired, repolls) = (fired.clone(), repolls.clone());
        Runner::new(config()).start(|_| async move {
            // A silent receive in the ring makes the turn after the first poll
            // defer its kernel service.
            let (socket, _peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let _recv = register_recv(Arc::new(socket.into()));

            let mut hooked = false;
            poll_fn(|cx| {
                // A later poll records whether the callback had run, then
                // completes.
                if mem::replace(&mut hooked, true) {
                    repolls.lock().push(fired.ran.load(Ordering::SeqCst));
                    return Poll::Ready(());
                }

                // Just before the worker waits, add a due timer, notify the
                // worker's word so the wait is refused, and make the root
                // ready.
                let (root, fired) = (cx.waker().clone(), fired.clone());
                when_current_worker_waits(move || {
                    assert_eq!(
                        kernel_service(),
                        (true, true),
                        "the turn must defer its kernel service"
                    );

                    let local = Local::current().unwrap();
                    local.borrow_mut().timers_mut().insert_due(waker(fired));
                    local.borrow().mailbox().unparker.unpark();
                    root.wake();
                });

                Poll::Pending
            })
            .await;
        });
    }));

    let repolls = mem::take(&mut *repolls.lock());
    if fail {
        // The callback's failure ends the drive before another root poll.
        let panic = result.expect_err("the callback's failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("injected pool worker callback failure"));
        assert!(
            repolls.is_empty(),
            "the failed worker polled its root again"
        );
    } else {
        // The callback ran before the root's second poll.
        result.unwrap();
        assert_eq!(repolls, [true], "the root was polled before the catch-up");
    }
}

/// A worker that steals one of two woken tasks offers it to the other workers
/// before a catch-up's callback that waits for it runs.
#[test]
fn test_callback_waiting_for_the_task_its_worker_stole_from_two_makes_progress() {
    callback_waits_for_the_task_its_worker_stole_from_a_backlog(2);
}

/// As [`test_callback_waiting_for_the_task_its_worker_stole_from_two_makes_progress`],
/// with three tasks woken, so the two the steal leaves behind are stealable.
#[test]
fn test_callback_waiting_for_the_task_its_worker_stole_from_three_makes_progress() {
    callback_waits_for_the_task_its_worker_stole_from_a_backlog(3);
}

/// A pool worker whose drive loop unwinds after it stole one task from a
/// backlog of woken tasks, before its poll, offers that task to the other
/// workers before its root is destroyed, so another worker runs it.
///
/// The root wakes two idle tasks into worker zero's run queue, which claims
/// worker one. Worker one steals the older alone and unwinds, and the root on
/// worker zero waits until that task has run, which only worker two, parked,
/// can do.
#[test]
fn test_unwinding_worker_offers_the_runnable_it_stole_from_a_backlog() {
    let thief = Arc::new(Mutex::new(None));
    let ran_on = Arc::new(Mutex::new(None));
    let kept = KeptPool::default();
    let keeper = kept.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (thief, ran_on) = (thief.clone(), ran_on.clone());
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
            keeper.keep(&context);
            let pool = context.shared.pool.clone();

            // The older woken task, which the steal takes, records its thread.
            let mut senders = Vec::new();
            let mut tasks = Vec::new();
            for i in 0..2 {
                let (sender, receiver) = oneshot::channel::<()>();
                senders.push(sender);
                let ran_on = (i == 0).then(|| ran_on.clone());
                tasks.push(context.child("queued").spawn(move |_| async move {
                    receiver.await.unwrap();
                    if let Some(ran_on) = ran_on {
                        *ran_on.lock() = Some(thread::current().id());
                    }
                }));
            }
            every_worker_waits(&pool).await;
            on_next_park(&pool, 1, ParkPoint::Took, {
                let thief = thief.clone();
                move || {
                    *thief.lock() = Some(thread::current().id());
                    panic!("worker one unwinds after its steal");
                }
            });

            // The second wake claims worker one, which steals the older task
            // while this root spins and unwinds before its poll.
            for sender in senders {
                sender.send(()).unwrap();
            }
            spin_until(
                || ran_on.lock().is_some(),
                "another worker must run the stolen task",
            );
            let _tasks = tasks;
            pending::<()>().await;
        })
    }));

    let panic = result.expect_err("the unwinding worker's panic is resumed");
    assert!(extract_panic_message(&*panic).contains("worker one unwinds after its steal"));
    let thief = (*thief.lock()).expect("worker one must steal");
    let ran_on = (*ran_on.lock()).expect("the stolen task must run");
    assert_ne!(ran_on, thief, "the unwinding worker ran the task");
    kept.check();
}

/// A worker zero that unwinds after it stole one task from a backlog of woken
/// tasks, before its poll, offers that task to the other workers before it
/// destroys its root, so a root destructor that waits for that task sees it
/// run.
///
/// A busy task on another worker wakes two idle tasks into its own run queue
/// once worker zero and the third worker wait. The second wake claims worker
/// zero, the lowest parked worker, which steals the older alone and unwinds.
/// The younger stays behind the busy task, so only the third worker, parked,
/// can run a task before the destructor releases the busy task.
#[test]
fn test_root_destructor_after_an_unwind_with_a_runnable_stolen_from_a_backlog_sees_it_run() {
    /// Waits a bounded time for a woken task to run when dropped after the
    /// steal, then releases the busy task.
    struct WaitOnDrop {
        /// Set once worker zero has stolen a task.
        took: Arc<AtomicBool>,
        /// Number of woken tasks that ran.
        ran: Arc<AtomicUsize>,
        /// Set if a woken task ran within the wait.
        progressed: Arc<AtomicBool>,
        /// Ends the busy task.
        release: Arc<AtomicBool>,
    }

    impl Drop for WaitOnDrop {
        fn drop(&mut self) {
            if self.took.load(Ordering::SeqCst) {
                let deadline = Instant::now() + TEST_TIMEOUT;
                while self.ran.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                    std::hint::spin_loop();
                }
                self.progressed
                    .store(self.ran.load(Ordering::SeqCst) != 0, Ordering::SeqCst);
            }
            self.release.store(true, Ordering::SeqCst);
        }
    }

    let took = Arc::new(AtomicBool::new(false));
    let progressed = Arc::new(AtomicBool::new(false));
    let kept = KeptPool::default();
    let keeper = kept.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (took, progressed) = (took.clone(), progressed.clone());
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(move |context| async move {
            keeper.keep(&context);
            let pool = context.shared.pool.clone();
            let woken = Recorded::spawn(&context, 2);
            let release = Arc::new(AtomicBool::new(false));
            let _guard = WaitOnDrop {
                took: took.clone(),
                ran: woken.ran.clone(),
                progressed,
                release: release.clone(),
            };
            every_worker_waits(&pool).await;

            // Worker zero steals the older woken task once this root waits,
            // and unwinds before its poll.
            on_next_park(&pool, 0, ParkPoint::Took, {
                let took = took.clone();
                move || {
                    took.store(true, Ordering::SeqCst);
                    panic!("worker zero unwinds after its steal");
                }
            });

            // The busy task waits until worker zero and the third worker wait
            // with no wake's claim and no search count left from its start,
            // then wakes both tasks into its own run queue and keeps its worker
            // busy until the root is destroyed.
            let _busy = spawn_elsewhere(&context, {
                let pool = pool.clone();
                let wakers = woken.wakers.clone();
                let release = release.clone();
                async move {
                    let other = if thread::current().name() == Some("iou-pool-1") {
                        2
                    } else {
                        1
                    };
                    let parked = || {
                        pool.idle().is_idle(0)
                            && pool.idle().is_idle(other)
                            && pool.idle().search_count() == 0
                    };
                    spin_until(
                        || parked() && is_waiting(&pool, 0) && is_waiting(&pool, other) && parked(),
                        "worker zero and the third worker must wait",
                    );
                    for waker in mem::take(&mut *wakers.lock()) {
                        waker.wake();
                    }
                    while !release.load(Ordering::SeqCst) {
                        std::hint::spin_loop();
                    }
                }
            });
            pending::<()>().await;
        })
    }));
    let panic = result.expect_err("the unwinding worker's panic is resumed");
    assert!(extract_panic_message(&*panic).contains("worker zero unwinds after its steal"));
    assert!(took.load(Ordering::SeqCst), "worker zero must steal");
    assert!(
        progressed.load(Ordering::SeqCst),
        "the root's destructor waited for a task only its unwinding worker could poll"
    );
    kept.check();
}

/// A worker that unwinds while it returns the search count of a steal, before
/// its next poll, offers what it stole to the other workers before its root is
/// destroyed, so another worker runs it.
///
/// The root wakes two idle tasks into worker zero's run queue, which claims
/// worker one. Worker one steals the older alone and unwinds at the last return
/// of its count. The root on worker zero waits until that task has run, which
/// only worker two, parked, can do.
#[test]
fn test_unwind_while_returning_the_count_of_a_steal_offers_the_stolen_runnable() {
    let thief = Arc::new(Mutex::new(None));
    let ran_on = Arc::new(Mutex::new(None));
    let kept = KeptPool::default();
    let keeper = kept.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (thief, ran_on) = (thief.clone(), ran_on.clone());
        Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
            keeper.keep(&context);
            let pool = context.shared.pool.clone();

            // The older woken task, which the steal takes, records its thread.
            let mut senders = Vec::new();
            let mut tasks = Vec::new();
            for i in 0..2 {
                let (sender, receiver) = oneshot::channel::<()>();
                senders.push(sender);
                let ran_on = (i == 0).then(|| ran_on.clone());
                tasks.push(context.child("queued").spawn(move |_| async move {
                    receiver.await.unwrap();
                    if let Some(ran_on) = ran_on {
                        *ran_on.lock() = Some(thread::current().id());
                    }
                }));
            }
            every_worker_waits(&pool).await;

            // On the turn the claim starts, worker one unwinds at the last
            // return of its count, after its steal.
            on_next_park(&pool, 1, ParkPoint::AfterMessages, {
                let thief = thief.clone();
                move || {
                    on_wake_point(WakePoint::LastSearchReturn, move || {
                        assert_eq!(Local::current().unwrap().borrow().ready().len(), 1);
                        *thief.lock() = Some(thread::current().id());
                        panic!("worker one unwinds after its steal");
                    })
                }
            });

            // The second wake claims worker one, which steals the older task
            // while this root spins.
            for sender in senders {
                sender.send(()).unwrap();
            }
            spin_until(
                || ran_on.lock().is_some(),
                "another worker must run the stolen task",
            );
            let _tasks = tasks;
            pending::<()>().await;
        })
    }));

    let panic = result.expect_err("the unwinding worker's panic is resumed");
    assert!(extract_panic_message(&*panic).contains("worker one unwinds after its steal"));
    let thief = (*thief.lock()).expect("worker one must steal");
    let ran_on = (*ran_on.lock()).expect("the stolen task must run");
    assert_ne!(ran_on, thief, "the unwinding worker ran the task");
    kept.check();
}

/// A callback that waits for the only task its worker stole, from a backlog of
/// two, sees a peer run it.
#[test]
fn test_callback_waiting_for_a_task_its_worker_stole_from_two_runs_it_elsewhere() {
    callback_waits_for_a_task_in_a_stolen_batch(2);
}

/// As [`test_callback_waiting_for_a_task_its_worker_stole_from_two_runs_it_elsewhere`],
/// with four tasks woken, so the steal takes two and the callback waits for
/// the newer one.
#[test]
fn test_callback_waiting_for_a_task_its_worker_stole_from_four_runs_it_elsewhere() {
    callback_waits_for_a_task_in_a_stolen_batch(4);
}

/// Takes return offered runnables one at a time, so no peer queues one of them
/// behind another that waits for it.
///
/// Worker one steals three of six woken tasks and offers them before a
/// callback that waits for the second. Worker two takes the first, which also
/// waits for the second. A share of the offer would queue the second behind
/// the first in worker two's run queue, alone, where worker zero, once its
/// root waits, could not steal it.
#[test]
fn test_offered_runnables_are_taken_one_at_a_time() {
    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let pool = context.shared.pool.clone();
        let blocked = Arc::new(Blocked::default());
        let started = Arc::new(AtomicBool::new(false));
        let succeeded = Arc::new(AtomicBool::new(false));
        let (senders, tasks) = spawn_waiting(&context, 6, &blocked, 1, {
            let blocked = blocked.clone();
            let started = started.clone();
            let succeeded = succeeded.clone();
            move || {
                started.store(true, Ordering::SeqCst);
                succeeded.store(wait_for(&blocked.target), Ordering::SeqCst);
            }
        });
        every_worker_waits(&pool).await;
        let (_, _peer) = occupy_worker_one(&context, true);
        every_worker_waits(&pool).await;

        let published = Arc::new(AtomicBool::new(false));
        stage_a_steal(&pool, &blocked, &published, 3, {
            let blocked = blocked.clone();
            move || {
                assert_eq!(kernel_service(), (true, true), "the enter must be deferred");
                let local = Local::current().unwrap();
                local.borrow_mut().defer_drop(blocked.callback());
            }
        });
        for sender in senders {
            sender.send(()).unwrap();
        }
        published.store(true, Ordering::SeqCst);

        // This root stays in its poll until a peer starts the first task, so
        // worker zero neither runs it first nor takes the offer before worker
        // two. Its wait then lets worker zero take from the offer too.
        spin_until(
            || started.load(Ordering::SeqCst),
            "a peer must start the first task",
        );
        for task in tasks {
            task.await.unwrap();
        }
        assert!(
            succeeded.load(Ordering::SeqCst),
            "a take queued the second offered task behind the first, which waits for it"
        );
        blocked.check("another worker must run the offered task the callback waits for");
    });
}

/// A worker offers what is left of a steal before callbacks that follow a
/// batch of polls, not only before its first poll, since a steal can take more
/// runnables than a batch polls.
///
/// The root wakes `2 * (BATCH_SIZE + 1)` idle tasks into worker zero's run
/// queue and stays in its poll. Worker one steals `BATCH_SIZE + 1` of them.
/// The oldest, polled first, defers a callback that waits for the newest,
/// which the batch leaves alone in worker one's run queue. The callback runs
/// after that batch, before worker one's next poll, so only worker two, held
/// until the callback starts, can run the newest.
#[test]
fn test_callback_after_a_batch_waiting_for_a_task_its_worker_stole_runs_it_elsewhere() {
    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let pool = context.shared.pool.clone();
        let blocked = Arc::new(Blocked::default());
        let (senders, tasks) =
            spawn_waiting(&context, 2 * (BATCH_SIZE + 1), &blocked, BATCH_SIZE, {
                let blocked = blocked.clone();
                move || {
                    let local = Local::current().unwrap();
                    local.borrow_mut().defer_drop(blocked.callback());
                }
            });
        every_worker_waits(&pool).await;

        let published = Arc::new(AtomicBool::new(false));
        stage_a_steal(&pool, &blocked, &published, BATCH_SIZE + 1, || {});
        for sender in senders {
            sender.send(()).unwrap();
        }
        published.store(true, Ordering::SeqCst);
        blocked.check("another worker must run the stolen task the callback waits for");
        for task in tasks {
            task.await.unwrap();
        }
    });
}

/// A paged replay keeps reads in flight between fills. The task that issued them may end before
/// they are observed, which closes its dedicated worker or releases them through its proxy,
/// discarding their registrations whether they are still pending or have landed unobserved. The
/// replay then reads those pages again on demand, so a partly consumed replay handed to another
/// task still yields every byte.
#[rstest::rstest]
fn test_paged_replay_survives_the_worker_that_issued_its_reads_closing(
    #[values(false, true)] dedicated: bool,
    #[values(false, true)] landed: bool,
) {
    use crate::{
        ReadOptions,
        buffer::paged::{CHECKSUM_SIZE, CacheRef, Writer},
    };
    use bytes::Buf as _;
    use commonware_utils::{NZU16, NZUsize};

    Runner::new(config()).start(|context| async move {
        // A sixteen page replay buffer over sixty-four pages splits into four page batches, so the
        // child's first fill leaves three batches in flight on its dedicated worker or on the
        // blocking I/O worker.
        const PAGE: u16 = 64;
        let physical = PAGE as usize + CHECKSUM_SIZE as usize;
        let buffer = 16 * physical;
        let data: Vec<u8> = (0..64 * PAGE as usize).map(|i| (i % 251) as u8).collect();
        let (blob, size) = context.open("partition", b"replay").await.unwrap();
        let cache = CacheRef::new(NZU16!(PAGE), NZUsize!(4));
        let writer = Writer::new(blob, size, buffer, cache).await.unwrap();
        let (writer, _) = writer.append(&data).await.unwrap();
        let (sealed, sync) = writer.seal().await.unwrap();
        sync.await.unwrap();

        let child = context.child("child");
        let child = if dedicated {
            child.dedicated()
        } else {
            child.shared(true)
        };
        let mut replay = child
            .spawn(move |context| async move {
                let mut replay = sealed
                    .replay(NZUsize!(buffer), ReadOptions::default())
                    .unwrap();
                assert!(replay.ensure(1).await.unwrap());
                if landed {
                    wait_until_reads_land(&context, dedicated).await;
                }
                replay
            })
            .await
            .unwrap();

        // Handle completion can precede the task's cleanup. Wait for its reservation, released
        // after that cleanup, so its registrations are gone before the replay is driven again.
        if dedicated {
            until_dedicated(&context).await;
        } else {
            until_blocking(&context, |state| state.reservations == 0).await;
        }

        assert!(replay.ensure(data.len()).await.unwrap());
        assert_eq!(replay.copy_to_bytes(data.len()).as_ref(), data);
        assert!(!replay.ensure(1).await.unwrap());
    });
}

/// Direct reads registered on a dedicated worker complete when a plain thread
/// observes them while that worker lives. A pending handle does not keep the
/// worker alive, so a handle first observed after the worker finished its
/// cleanup, or after the runner shut down, reports closure.
#[test]
#[allow(clippy::async_yields_async)]
fn test_direct_reads_outlive_their_origin_worker() {
    static RANGES: [(u64, usize); 4] = [(0, 4096), (100, 5000), (4096, 0), (8000, 4288)];
    let unobserved = Runner::new(config()).start(|context| async move {
        // A blob of three blocks of patterned bytes, and a check of a batch's
        // buffers against it.
        let data: Vec<u8> = (0..3 * 4096).map(|i| (i % 251) as u8).collect();
        let check = |bufs: Vec<IoBufsMut>| {
            for (bufs, &(offset, len)) in bufs.into_iter().zip(&RANGES) {
                let offset = offset as usize;
                assert_eq!(bufs.coalesce().as_ref(), &data[offset..offset + len]);
            }
        };

        let (blob, _) = context.open("partition", b"direct").await.unwrap();
        blob.write_at(0, data.clone(), WriteOptions::default())
            .await
            .unwrap();

        let blob = Arc::new(blob);

        // Observed from a plain thread while the origin worker services the
        // reads.
        let origin = blob.clone();
        let bufs = context
            .child("alive")
            .dedicated()
            .spawn(move |context| async move {
                let handle = origin
                    .start_read_many(&RANGES, ReadOptions::DONT_CACHE)
                    .await;

                let observer = thread::spawn(move || block_on(handle));
                while !observer.is_finished() {
                    context.sleep(Duration::from_millis(1)).await;
                }

                observer.join().unwrap()
            })
            .await
            .unwrap();

        check(bufs.unwrap());

        // First observed after the origin worker finished its cleanup.
        let origin = blob.clone();
        let handle = context
            .child("exited")
            .dedicated()
            .spawn(move |_| async move {
                origin
                    .start_read_many(&RANGES, ReadOptions::DONT_CACHE)
                    .await
            })
            .await
            .unwrap();

        // Wait until no reservation remains, so the origin worker has finished
        // its cleanup.
        until_dedicated(&context).await;

        // The reads were never observed while their origin lived, so they
        // report closure.
        let result = thread::spawn(move || block_on(handle)).join().unwrap();
        assert!(matches!(result, Err(Error::Closed)));

        // First observed after the runner shut down.
        blob.start_read_many(&RANGES, ReadOptions::DONT_CACHE).await
    });

    // The runner shut down before the handle was first polled, so it reports
    // closure.
    assert!(matches!(block_on(unobserved), Err(Error::Closed)));
}

/// Worker zero must close the dedicated gate and blocking pool before closing
/// the ordinary task set, so any observer that sees task-set closure also sees
/// dedicated and blocking spawns refused.
#[test]
fn test_gates_close_before_task_set() {
    let observed = Arc::new(Mutex::new(None));
    Runner::new(config()).start(|_| {
        // Worker zero runs the builder on this thread, so it records the gate
        // states when it closes the task set.
        TASK_SET_CLOSED.with(|slot| *slot.borrow_mut() = Some(observed.clone()));
        async {}
    });

    // Both the dedicated gate and the blocking pool were already closed.
    assert_eq!(*observed.lock(), Some((true, true)));
}

/// A sleep created during root construction whose deadline elapses before the
/// drive loop starts must complete immediately on its first poll.
#[test]
fn test_expired_sleep_created_during_root_construction_completes_on_first_poll() {
    Runner::new(config().with_worker_threads(NZUsize!(1))).start(|context| {
        // Duration >= UNCHECKED_SLEEP (1 ms) keeps its creation instant, so the
        // first poll relies on Worker::drive sampling the clock after build().
        let duration = Duration::from_millis(2);
        let mut sleep = Box::pin(context.sleep(duration));

        // Block the builder until the deadline has passed.
        let expires_by = Instant::now() + duration;
        thread::sleep(expires_by.saturating_duration_since(Instant::now()));

        async move {
            // The root's first poll finds the sleep expired.
            assert!(
                sleep.as_mut().now_or_never().is_some(),
                "already-expired sleep created during root construction must complete on first poll"
            );
        }
    });
}

/// Exiting Runner::start, normally or via panic, must finish the root task's
/// running metric so retained contexts observe zero running root tasks.
#[test]
fn test_root_running_metric_finishes_on_exit() {
    // A normal exit leaves the root's gauge at zero.
    let context = Runner::new(config()).start(|context| async move { context });
    assert_eq!(
        context
            .shared
            .metrics
            .tasks_running
            .get_or_create(&Label::root())
            .get(),
        0
    );

    // A failing root hands out its gauge before it panics.
    let gauge = Arc::new(Mutex::new(None::<raw::Gauge>));
    let slot = gauge.clone();
    let result = catch_unwind(AssertUnwindSafe(move || {
        Runner::new(config()).start(move |context| async move {
            *slot.lock() = Some(
                context
                    .shared
                    .metrics
                    .tasks_running
                    .get_or_create(&Label::root())
                    .clone(),
            );

            panic!("root failure for metric finish check");
        });
    }));

    // Exiting through the panic also finishes the metric.
    assert!(result.is_err());
    assert_eq!(gauge.lock().as_ref().unwrap().get(), 0);
}
