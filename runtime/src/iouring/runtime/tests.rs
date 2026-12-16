//! Runtime configuration, task placement, worker reservations, pool, search and
//! park, and cleanup tests, with hooks that pause a pool worker at a point of
//! its park.

use super::{
    super::{
        engine::{
            driver::{
                MAX_FLUSHES,
                tests::{fail_after_completion, in_flight, make_file, on_service_while_acquiring},
            },
            park::{Unparker, tests::waiting},
            request::{RecvRequest, Request, RequestOutput, SendRequest, SyncRequest},
            waiter::{Observer, WaiterId},
        },
        operation::{Operation, start_sync},
        sched::{
            idle::tests::{WakePoint, on_wake_point},
            pool::tests::on_next_overflow,
            queue::CAPACITY,
            task::{
                Task,
                tests::{AFTER_INSERT, cancelled},
            },
            timers,
        },
        slab::Id,
        wheel::BUDGET,
    },
    pool::BACKLOG_SLICE,
    *,
};
use crate::{
    Blob as _, IoBuf, IoBufMut, IoBufs, IoBufsMut, Listener as _, Metrics as _, Network as _,
    ReadOptions, Resolver as _, Runner as _, Sink as _, Storage as _, Strategizer as _,
    Stream as _, WriteOptions,
    utils::{extract_panic_message, reschedule},
};
use bytes::Bytes;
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
    collections::HashSet,
    fs::{self, File},
    future::{Pending, Ready},
    io::{self, Read as _, Write as _},
    os::{fd::OwnedFd, unix::net::UnixStream},
    panic::panic_any,
    process::Command,
    ptr,
    sync::{
        Barrier, OnceLock, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    task::Wake,
    thread::{self, ThreadId},
};

/// Bound individual synchronous channel waits within the test process.
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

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

    /// Number of blocking threads this thread creates before creating one
    /// fails. The runner's thread creates the minimum blocking threads.
    static BLOCKING_FAIL_AFTER: Cell<Option<usize>> = const { Cell::new(None) };

    /// Blocking pool of the runner in which `BLOCKING_FAIL_AFTER` last failed
    /// a blocking thread's creation, kept past the runner.
    static BLOCKING_KEPT: RefCell<Option<Arc<blocking::Pool>>> = const { RefCell::new(None) };

    /// Shared services of the runner whose pool last started, to observe their release.
    static POOL_SHARED: RefCell<Weak<Shared>> = const { RefCell::new(Weak::new()) };

    /// Pool of the runner whose pool last started, kept past the runner.
    static POOL_KEPT: RefCell<Option<Arc<Pool>>> = const { RefCell::new(None) };
}

/// Keeps a runner's pool past the runner, so that dropping it once the runner
/// has returned or unwound runs the checks of the pool's idle state outside any
/// unwind.
#[derive(Clone, Default)]
struct KeptPool(Arc<Mutex<Option<Arc<Pool>>>>);

impl KeptPool {
    /// Keep the pool of the runner `context` belongs to.
    fn keep(&self, context: &Context) {
        *self.0.lock() = Some(context.shared.pool.clone());
    }

    /// Run `check_pool` on the kept pool. Panics if none was kept.
    fn check(&self) {
        check_pool(self.0.lock().take().expect("a pool must be kept"));
    }
}

/// Check that every task cell was freed, then drop the last reference to
/// `pool`. Each cell holds a weak reference to its pool, so none left means no
/// runnable leaked. The drop asserts that every worker withdrew from the idle
/// set and returned its search count.
fn check_pool(pool: Arc<Pool>) {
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
enum FaultKey {
    /// Startup faults for any worker of this runner.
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
enum WorkerFault {
    /// Reject thread creation after taking ownership of its launch.
    Launch,
    /// Fail io_uring ring initialization on the newly created worker thread.
    Startup,
    /// Pause a worker after it releases its reservation.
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
struct WorkerFaultGuard(FaultKey);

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
fn inject_worker_fault(key: FaultKey, fault: WorkerFault) -> WorkerFaultGuard {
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
fn take_worker_fault(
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

/// Model a rejected thread destroying `launch` before reporting launch failure.
pub(super) fn before_dedicated_launch(
    launch: Launch<dedicated::Reservation>,
) -> Launch<dedicated::Reservation> {
    if take_worker_fault(ptr::from_ref(&*launch.shared.dedicated).cast(), |fault| {
        matches!(fault, WorkerFault::Launch)
    })
    .is_some()
    {
        // Dispose before raising the injected panic so a destructor can itself
        // panic without causing a second panic during unwinding.
        drop(launch);
        panic!("failed to spawn thread: injected worker launch failure");
    }

    launch
}

/// Reject the creation of a blocking thread, as a failed thread creation would,
/// when a launch fault is installed for `pool` or `BLOCKING_FAIL_AFTER`
/// selects it. Runs under the pool's lock, which the fault state does not
/// take.
pub(super) fn before_blocking_thread(pool: &Arc<blocking::Pool>) -> io::Result<()> {
    let armed = BLOCKING_FAIL_AFTER.get().is_some_and(|remaining| {
        BLOCKING_FAIL_AFTER.set(remaining.checked_sub(1));
        remaining == 0
    });

    if armed {
        BLOCKING_KEPT.set(Some(pool.clone()));
    }

    if armed
        || take_worker_fault(ptr::from_ref(&**pool).cast(), |fault| {
            matches!(fault, WorkerFault::Launch)
        })
        .is_some()
    {
        return Err(io::Error::other("injected worker launch failure"));
    }

    Ok(())
}

/// Run a one-shot callback on a blocking thread that has given up its slot,
/// before it exits and stops counting in `pool`.
pub(super) fn before_blocking_exit(pool: &Arc<blocking::Pool>) {
    if let Some(WorkerFault::BeforeBlockingExit(callback)) =
        take_worker_fault(ptr::from_ref(&**pool).cast(), |fault| {
            matches!(fault, WorkerFault::BeforeBlockingExit(_))
        })
    {
        callback();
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
struct DropCount(Arc<AtomicUsize>);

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

/// Panic payload that can raise one further panic during destruction.
struct PanicPayload {
    /// Number of payloads destroyed, including an incorrectly dropped secondary payload.
    drops: Arc<AtomicUsize>,
    /// Whether destruction should panic with a non-panicking replacement payload.
    panics: bool,
}

impl Drop for PanicPayload {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
        if self.panics {
            panic_any(Self {
                drops: self.drops.clone(),
                panics: false,
            });
        }
    }
}

/// Dedicated gate or blocking pool whose reservation count stays active during
/// rejected-payload disposal.
enum ReservationOwner {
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

/// Rejected future whose destructor checks that worker tracking still covers it.
struct RejectedPayload {
    /// Gate or blocking pool kept unlocked with one reservation during disposal.
    owner: ReservationOwner,
    /// Number of times the rejected future was destroyed.
    drops: Arc<AtomicUsize>,
    /// Whether disposal also raises a failure for containment to handle.
    panic_on_drop: bool,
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
fn config() -> Config {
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
fn on_next_park(pool: &Pool, index: u32, point: ParkPoint, hook: impl FnOnce() + Send + 'static) {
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
    static BEFORE_ABORT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };

}

/// Whether worker `index` of `pool` is published idle and waits for a wake,
/// on its futex or in its io_uring wait.
fn is_waiting(pool: &Pool, index: u32) -> bool {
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
fn wait_until_every_worker_waits(pool: &Pool) {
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
fn spin_until(done: impl Fn() -> bool, what: &str) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::hint::spin_loop();
    }
}

/// Poll `future` with a waker that does nothing until it is ready, and return
/// its output. Panics with `what` if it is not ready within [`TEST_TIMEOUT`].
fn poll_until_ready<F: Future + Unpin>(future: &mut F, what: &str) -> F::Output {
    let deadline = Instant::now() + TEST_TIMEOUT;
    let mut cx = TaskContext::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = Pin::new(&mut *future).poll(&mut cx) {
            return output;
        }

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
struct PanickingDrop(Arc<AtomicUsize>);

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
fn wait_started(started: &Mutex<Option<ThreadId>>) -> ThreadId {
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
fn spawn_elsewhere<T, Fut>(context: &Context, f: Fut) -> (Handle<T>, ThreadId)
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

/// Spawn `left` tasks one at a time from threads outside the pool, each while
/// its predecessor polls, so each waits in the global queue alone. Each records
/// `polls` when it starts, and the last sends the records through `done`.
fn chain_foreign_spawns(
    context: Context,
    polls: Arc<AtomicUsize>,
    mut records: Vec<usize>,
    left: usize,
    done: oneshot::Sender<Vec<usize>>,
) {
    thread::spawn(move || {
        let next = context.child("chain");
        context.child("foreign").spawn(move |_| async move {
            records.push(polls.load(Ordering::Relaxed));
            if left == 1 {
                let _ = done.send(records);
            } else {
                chain_foreign_spawns(next, polls, records, left - 1, done);
            }
        });
    })
    .join()
    .unwrap();
}

/// Start a task on worker one that holds a receive in its io_uring ring when
/// `in_ring`, so worker one waits in its io_uring ring rather than on its
/// futex. Returns worker one's thread and the receive's peer.
fn occupy_worker_one(context: &Context, in_ring: bool) -> (ThreadId, Option<UnixStream>) {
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

/// A waker whose destruction panics, so releasing its timer fails the worker
/// that holds it.
struct PanicOnDrop;

impl ArcWake for PanicOnDrop {
    fn wake_by_ref(_: &Arc<Self>) {}
}

impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        if !thread::panicking() {
            panic!("injected pool worker failure during shutdown");
        }
    }
}

/// Wakes a stored task waker, then panics. The wake queues the task on the
/// current worker, so the failing worker still holds the task's runnable.
struct WakeThenPanic(Mutex<Option<Waker>>);

impl ArcWake for WakeThenPanic {
    fn wake_by_ref(this: &Arc<Self>) {
        if let Some(waker) = this.0.lock().take() {
            waker.wake();
        }
        panic!("injected pool worker callback failure");
    }
}

/// Wait in the root until every worker of `pool` waits for a wake. A thread
/// outside the pool runs [`wait_until_every_worker_waits`], so the root's own
/// worker parks as well.
async fn every_worker_waits(pool: &Arc<Pool>) {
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

/// Idle tasks a test wakes when it chooses. Each records its waker on its first
/// poll and returns pending, then counts its second poll and completes.
struct Recorded {
    /// Wakers of the tasks polled once and not woken since.
    wakers: Arc<Mutex<Vec<Waker>>>,
    /// Number of tasks polled a second time.
    ran: Arc<AtomicUsize>,
    /// The tasks' handles.
    tasks: Vec<Handle<()>>,
}

impl Recorded {
    /// Spawn `count` recording tasks.
    fn spawn(context: &Context, count: usize) -> Self {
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
    fn wake(&self) {
        for waker in mem::take(&mut *self.wakers.lock()) {
            waker.wake();
        }
    }

    /// Number of tasks polled a second time.
    fn ran(&self) -> usize {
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
/// the turn's own service, so on worker one only the catch-up service can
/// collect it in this turn, although a peer can rescue it first. The timer's
/// callback wakes two idle tasks into worker one's run queue and blocks until
/// worker two, parked, has run one of them, while the root holds worker zero. A
/// count held across the callback would keep worker two asleep.
///
/// The hook also checks that the turn deferred its kernel service, and the
/// callback must start in that same turn. A worker that went round without the
/// catch-up would poll first and collect the timer in its next turn's own
/// service. Returning the count wakes worker two, which can rescue the timer
/// before worker one's catch-up reaches it. The callback then starts on worker
/// two, and that run says nothing about the catch-up.
fn catch_up_callback_after_the_count_returns(catch_up: CatchUp) {
    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let pool = context.shared.pool.clone();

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
        // due when it is inserted, so on worker one only the catch-up service
        // can collect it in this turn, although a peer can rescue it first. The
        // turn deferred its kernel service to the wait it will not reach, so it
        // owes the catch-up.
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

        // The catch-up service collected the timer in the turn that owed it, so
        // before worker one polled again, unless a peer rescued the timer first
        // and ran the callback on its own thread.
        let (owner_thread, owed_turn) = owed.lock().expect("worker one must register the timer");
        let (ran_thread, started_turn) = callback.started.lock().expect("the callback must start");
        if ran_thread == owner_thread {
            assert_eq!(
                started_turn, owed_turn,
                "the catch-up service must run in the turn that owes it"
            );
        }
        for task in backlog.tasks.into_iter().chain(woken.tasks) {
            task.await.unwrap();
        }
        drop(peer);
    });
}

/// An identity no request has, so neither its cancellation nor its forward
/// makes the worker that applies it ready.
fn stale_waiter() -> WaiterId {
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

#[test]
fn test_execution_modes_share_ordinary_descendants() {
    let ordinary = thread::current().id();
    Runner::new(config()).start(|context| async move {
        for mode in [
            None,
            Some(Execution::Shared(false)),
            Some(Execution::Dedicated),
            Some(Execution::Shared(true)),
        ] {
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

                    parent
                })
                .await
                .unwrap();

            assert_eq!(
                parent == ordinary,
                matches!(mode, None | Some(Execution::Shared(false)))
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

                        // The root awaits this parent asynchronously, leaving the ordinary
                        // worker available while the parent's thread blocks.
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

#[test]
fn test_aborted_context_skips_factories_for_every_placement() {
    Runner::new(config()).start(|context| async move {
        context.tree.abort();

        for execution in [
            Execution::Shared(false),
            Execution::Dedicated,
            Execution::Shared(true),
        ] {
            let mut rejected = context.child("rejected");
            rejected.execution = execution;
            let handle = rejected.spawn(|_| -> Ready<()> {
                panic!("an aborted context must not invoke its factory");
            });

            assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        }

        assert_eq!(context.shared.dedicated.state().live, 0);
        assert_eq!(context.shared.blocking.state().reservations, 0);
    });
}

#[test]
fn test_closed_task_set_skips_local_and_foreign_factories() {
    for foreign in [false, true] {
        Runner::new(config()).start(|context| async move {
            // Close only the set, leaving the worker and the global queue open,
            // so the refusal comes from the spawn's check of the set.
            context.shared.tasks.close();

            // Spawn from the worker's thread and from another thread.
            let spawn = move || {
                context.spawn(|_| -> Ready<()> {
                    panic!("a closed task set must not invoke its factory");
                })
            };
            let handle = if foreign {
                thread::spawn(spawn).join().unwrap()
            } else {
                spawn()
            };

            assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        });
    }
}

#[test]
fn test_closed_gate_and_blocking_pool_skip_factories() {
    Runner::new(config()).start(|context| async move {
        // Leave supervision open so rejection must come from each gate.
        context.shared.dedicated.close();
        let dedicated = context
            .child("rejected_dedicated")
            .dedicated()
            .spawn(|_| -> Ready<()> {
                panic!("a closed dedicated gate must not invoke its factory");
            });
        assert!(matches!(dedicated.now_or_never(), Some(Err(Error::Closed))));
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
        until_blocking(&context, |state| state.reservations == 0).await;

        context.shared.blocking.close();
        let blocking = context
            .child("rejected_blocking")
            .shared(true)
            .spawn(|_| -> Ready<()> {
                panic!("a closed blocking pool must not invoke its factory");
            });
        assert!(matches!(blocking.now_or_never(), Some(Err(Error::Closed))));
        assert_eq!(context.shared.blocking.state().reservations, 0);
    });
}

#[test]
fn test_closed_runner_rejects_blocking_spawn_before_factory() {
    let escaped = Runner::new(config()).start(|context| async { context });
    let drops = Arc::new(AtomicUsize::new(0));
    let payload = DropCount(drops.clone());

    let handle = escaped
        .child("closed")
        .shared(true)
        .spawn(move |_| -> Ready<()> {
            let _payload = payload;
            panic!("closed worker invoked user closure");
        });

    assert!(matches!(block_on(handle), Err(Error::Closed)));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn test_dedicated_reservation_before_close_remains_counted_until_release() {
    let gate = Arc::new(dedicated::Gate::default());
    let worker_gate = gate.clone();
    let (reserved, reserving) = mpsc::channel();
    let (release, released) = mpsc::channel();

    let worker = thread::spawn(move || {
        let reservation = worker_gate.reserve().unwrap();
        reserved.send(()).unwrap();
        released.recv_timeout(TEST_TIMEOUT).unwrap();
        drop(reservation);
    });

    // Close only after the worker owns a reservation. Closure rejects new
    // reservations while retaining responsibility for this worker.
    reserving.recv_timeout(TEST_TIMEOUT).unwrap();
    gate.close();
    assert_eq!(gate.state().live, 1);
    assert!(gate.reserve().is_none());

    let waiting_gate = gate.clone();
    let (finished, completion) = mpsc::channel();
    let waiter = thread::spawn(move || {
        waiting_gate.wait();
        finished.send(()).unwrap();
    });

    assert!(matches!(
        completion.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));

    // Releasing the last reservation permits the gate wait to finish.
    release.send(()).unwrap();
    completion.recv_timeout(TEST_TIMEOUT).unwrap();
    worker.join().unwrap();
    waiter.join().unwrap();

    assert_eq!(gate.state().live, 0);
}

#[test]
fn test_dedicated_closure_before_reservation_rejects_without_tracking() {
    let gate = Arc::new(dedicated::Gate::default());
    gate.close();
    let worker_gate = gate.clone();
    thread::spawn(move || assert!(worker_gate.reserve().is_none()))
        .join()
        .unwrap();

    assert_eq!(gate.state().live, 0);
    gate.wait();
}

#[test]
fn test_blocking_reservation_before_close_remains_counted_until_release() {
    let pool = Arc::new(blocking::Pool::default());
    let worker_pool = pool.clone();
    let (reserved, reserving) = mpsc::channel();
    let (release, released) = mpsc::channel();

    let worker = thread::spawn(move || {
        let reservation = worker_pool.reserve().unwrap();
        reserved.send(()).unwrap();
        released.recv_timeout(TEST_TIMEOUT).unwrap();
        drop(reservation);
    });

    // Close only after the worker owns a reservation. Closure rejects new
    // reservations while retaining responsibility for this worker.
    reserving.recv_timeout(TEST_TIMEOUT).unwrap();
    pool.close();
    assert_eq!(pool.state().reservations, 1);
    assert!(pool.reserve().is_none());

    let waiting_pool = pool.clone();
    let (finished, completion) = mpsc::channel();
    let waiter = thread::spawn(move || {
        waiting_pool.wait();
        finished.send(()).unwrap();
    });

    assert!(matches!(
        completion.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));

    // Releasing the last reservation permits the pool wait to finish.
    release.send(()).unwrap();
    completion.recv_timeout(TEST_TIMEOUT).unwrap();
    worker.join().unwrap();
    waiter.join().unwrap();

    assert_eq!(pool.state().reservations, 0);
}

#[test]
fn test_blocking_closure_before_reservation_rejects_without_tracking() {
    let pool = Arc::new(blocking::Pool::default());
    pool.close();
    let worker_pool = pool.clone();
    thread::spawn(move || assert!(worker_pool.reserve().is_none()))
        .join()
        .unwrap();

    assert_eq!(pool.state().reservations, 0);
    pool.wait();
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

#[test]
fn test_reservation_covers_factory_construction_through_shutdown() {
    /// Signal worker registration closure while ordinary tasks are destroyed.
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
        let (metadata, received) = mpsc::channel();
        let (closing, closed) = mpsc::channel();
        let (release, released) = mpsc::channel();

        let runner = thread::spawn(move || {
            Runner::new(config()).start(|context| async move {
                // Ordinary task disposal follows registry closure. Its signal
                // observes shutdown without depending on root Drop ordering.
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

        // Worker registration is closed while the foreign factory remains blocked.
        let (dedicated, blocking, publisher) = received.recv_timeout(TEST_TIMEOUT).unwrap();
        closed.recv_timeout(TEST_TIMEOUT).unwrap();
        if matches!(execution, Execution::Dedicated) {
            assert!(dedicated.state().closed);
            assert_eq!(dedicated.state().live, 1);
        } else {
            assert!(blocking.state().closed);
            assert_eq!(blocking.state().reservations, 1);
        }
        assert!(!runner.is_finished());
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        // The reservation covers construction through rejected publication and
        // disposal.
        release.send(()).unwrap();
        let handle = publisher.join().unwrap();
        runner.join().unwrap();

        assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        assert_eq!(dedicated.state().live, 0);
        assert_eq!(blocking.state().reservations, 0);
        assert_eq!(blocking.state().threads, 0);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(!polled.load(Ordering::Relaxed));
    }
}

/// Destructor captured by a future whose launch is refused after registration
/// closes and before the supervision tree is aborted.
struct RefusedLaunchDrop<F: FnOnce()> {
    /// Thread that called `spawn`, which must run this destructor.
    caller: ThreadId,
    /// Descendant of the refused task, already aborted before disposal.
    descendant: Arc<Tree>,
    /// Running-task metric for the refused task, already zero before disposal.
    running: raw::Gauge,
    /// Unaborted sibling context used to reenter the runtime during disposal.
    sibling: Option<Context>,
    /// Placement-specific check run outside runtime locks while any
    /// reservation is still held.
    check: Option<F>,
    /// Number of times this destructor ran.
    drops: Arc<AtomicUsize>,
    /// Whether this destructor panics after its checks.
    panic_on_drop: bool,
}

impl<F: FnOnce()> Drop for RefusedLaunchDrop<F> {
    fn drop(&mut self) {
        assert_eq!(thread::current().id(), self.caller);
        assert!(Tree::child(&self.descendant).1);
        assert_eq!(self.running.get(), 0);

        if let Some(check) = self.check.take() {
            check();
        }

        // Reenter the runtime for every placement using an unaborted sibling
        // context. Closure must refuse every nested spawn without deadlocking
        // or invoking its factory.
        if let Some(sibling) = self.sibling.take() {
            for execution in [
                Execution::Shared(false),
                Execution::Dedicated,
                Execution::Shared(true),
            ] {
                let mut nested = sibling.child("reentrant");
                nested.execution = execution;
                let handle = nested.spawn(|_| -> Ready<()> {
                    panic!("a closed runner must not invoke a reentrant factory");
                });

                assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
            }
        }

        self.drops.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic_on_drop, "refused launch destructor failed");
    }
}

/// An ordinary spawn whose factory returns after shutdown closes registration
/// and before the supervision tree is aborted is refused and dropped unpolled
/// on its caller, where a reentrant destructor works and a panicking one
/// unwinds to the caller's boundary.
#[test]
fn test_ordinary_spawn_refused_between_close_and_abort() {
    for catch in [false, true] {
        for panic_on_drop in [false, true] {
            let drops = Arc::new(AtomicUsize::new(0));
            let polled = Arc::new(AtomicBool::new(false));
            let (release, released) = mpsc::channel();
            let (done, finished) = mpsc::channel();
            let (publisher_tx, publisher_rx) = mpsc::channel();

            let runner = thread::spawn({
                let drops = drops.clone();
                let polled = polled.clone();
                move || {
                    Runner::new(config().with_catch_panics(catch)).start(|context| {
                        let shared = context.shared.clone();
                        let sibling = context.child("sibling");
                        let sibling_tree = sibling.tree.clone();
                        BEFORE_ABORT.with(|slot| {
                            *slot.borrow_mut() = Some(Box::new(move || {
                                assert!(shared.tasks.is_closed());
                                assert!(!Tree::child(&sibling_tree).1);
                                release.send(()).unwrap();
                                finished.recv_timeout(TEST_TIMEOUT).unwrap();
                            }));
                        });

                        async move {
                            let (entered, entering) = oneshot::channel();
                            let child = context.child("refused");
                            let label = Label::task(child.name.clone(), Execution::Shared(false));
                            let running = context
                                .shared
                                .metrics
                                .tasks_running
                                .get_or_create(&label)
                                .clone();

                            let publisher = thread::spawn(move || {
                                let caller = thread::current().id();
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
                                            sibling: Some(sibling),
                                            check: Some(|| {}),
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
                                    let panic = result.err().expect(
                                        "refused launch destructor panic must reach its caller",
                                    );
                                    assert_eq!(
                                        extract_panic_message(&*panic),
                                        "refused launch destructor failed"
                                    );
                                } else {
                                    let handle = result.expect("refused launch must return handle");
                                    assert!(matches!(
                                        handle.now_or_never(),
                                        Some(Err(Error::Closed))
                                    ));
                                }

                                assert_eq!(drops.load(Ordering::SeqCst), 1);
                                assert!(!polled.load(Ordering::SeqCst));
                                assert_eq!(running.get(), 0);
                                done.send(()).unwrap();
                            });

                            entering.await.unwrap();
                            publisher_tx.send(publisher).unwrap();
                        }
                    });
                }
            });

            let publisher = publisher_rx.recv_timeout(TEST_TIMEOUT).unwrap();
            publisher.join().unwrap();
            runner.join().unwrap();
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert!(!polled.load(Ordering::SeqCst));
        }
    }
}

/// A dedicated spawn whose factory returns after shutdown closes registration
/// and before the supervision tree is aborted starts no thread, aborts its
/// subtree, and drops unpolled on its caller before releasing its reservation.
#[test]
fn test_dedicated_launch_refused_between_close_and_abort() {
    for catch in [false, true] {
        for panic_on_drop in [false, true] {
            let drops = Arc::new(AtomicUsize::new(0));
            let polled = Arc::new(AtomicBool::new(false));
            let (release, released) = mpsc::channel();
            let (done, finished) = mpsc::channel();
            let (publisher_tx, publisher_rx) = mpsc::channel();

            let runner = thread::spawn({
                let drops = drops.clone();
                let polled = polled.clone();
                move || {
                    Runner::new(config().with_catch_panics(catch)).start(|context| {
                        let shared = context.shared.clone();
                        let sibling = context.child("sibling");
                        let sibling_tree = sibling.tree.clone();
                        BEFORE_ABORT.with(|slot| {
                            *slot.borrow_mut() = Some(Box::new(move || {
                                {
                                    let state = shared.dedicated.state();
                                    assert!(state.closed);
                                    assert_eq!(state.live, 1);
                                }
                                assert!(!Tree::child(&sibling_tree).1);

                                // Any attempt to start a thread for the refused
                                // launch panics with an injected launch failure.
                                let _fault = inject_worker_fault(
                                    FaultKey::Dedicated(Arc::downgrade(&shared.dedicated)),
                                    WorkerFault::Launch,
                                );
                                release.send(()).unwrap();
                                finished.recv_timeout(TEST_TIMEOUT).unwrap();
                            }));
                        });

                        async move {
                            let (entered, entering) = oneshot::channel();
                            let gate = context.shared.dedicated.clone();
                            let child = context.child("refused").dedicated();
                            let label = Label::task(child.name.clone(), Execution::Dedicated);
                            let running = context
                                .shared
                                .metrics
                                .tasks_running
                                .get_or_create(&label)
                                .clone();

                            let publisher = thread::spawn(move || {
                                let caller = thread::current().id();
                                let drop_gate = gate.clone();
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
                                            sibling: Some(sibling),
                                            check: Some(move || {
                                                assert_eq!(drop_gate.state().live, 1);
                                            }),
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
                                    let panic = result.err().expect(
                                        "refused launch destructor panic must reach its caller",
                                    );
                                    assert_eq!(
                                        extract_panic_message(&*panic),
                                        "refused launch destructor failed"
                                    );
                                } else {
                                    let handle = result.expect("refused launch must return handle");
                                    assert!(matches!(
                                        handle.now_or_never(),
                                        Some(Err(Error::Closed))
                                    ));
                                }

                                assert_eq!(drops.load(Ordering::SeqCst), 1);
                                assert!(!polled.load(Ordering::SeqCst));
                                assert_eq!(running.get(), 0);
                                assert_eq!(gate.state().live, 0);
                                done.send(()).unwrap();
                            });

                            entering.await.unwrap();
                            publisher_tx.send(publisher).unwrap();
                        }
                    });
                }
            });

            let publisher = publisher_rx.recv_timeout(TEST_TIMEOUT).unwrap();
            publisher.join().unwrap();
            runner.join().unwrap();
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert!(!polled.load(Ordering::SeqCst));
        }
    }
}

/// A blocking spawn whose factory returns after shutdown closes registration
/// and before the supervision tree is aborted neither starts a thread nor
/// queues its task, aborts its subtree, and drops unpolled on its caller before
/// releasing its reservation.
#[test]
fn test_blocking_launch_refused_between_close_and_abort() {
    for catch in [false, true] {
        for panic_on_drop in [false, true] {
            for active_thread in [false, true] {
                let drops = Arc::new(AtomicUsize::new(0));
                let polled = Arc::new(AtomicBool::new(false));
                let (release, released) = mpsc::channel();
                let (done, finished) = mpsc::channel();
                let (publisher_tx, publisher_rx) = mpsc::channel();
                let active = usize::from(active_thread);

                let runner = thread::spawn({
                    let drops = drops.clone();
                    let polled = polled.clone();
                    move || {
                        let cfg = config()
                            .with_catch_panics(catch)
                            .with_max_blocking_threads(NZU32!(1));
                        Runner::new(cfg).start(|context| {
                            let shared = context.shared.clone();
                            let sibling = context.child("sibling");
                            let sibling_tree = sibling.tree.clone();
                            BEFORE_ABORT.with(|slot| {
                                *slot.borrow_mut() = Some(Box::new(move || {
                                    {
                                        let state = shared.blocking.state();
                                        assert!(state.closed);
                                        assert_eq!(
                                            (
                                                state.reservations,
                                                state.slots,
                                                state.threads,
                                                state.queue.len(),
                                            ),
                                            (active + 1, active, active, 0)
                                        );
                                    }
                                    assert!(!Tree::child(&sibling_tree).1);

                                    // Any attempt to start a thread for the
                                    // refused launch panics with an injected
                                    // launch failure.
                                    let _fault = inject_worker_fault(
                                        FaultKey::Blocking(Arc::downgrade(&shared.blocking)),
                                        WorkerFault::Launch,
                                    );
                                    release.send(()).unwrap();
                                    finished.recv_timeout(TEST_TIMEOUT).unwrap();
                                }));
                            });

                            async move {
                                if active_thread {
                                    let (started, starting) = oneshot::channel();
                                    context.child("active").shared(true).spawn(
                                        move |_| async move {
                                            started.send(()).unwrap();
                                            pending::<()>().await;
                                        },
                                    );
                                    starting.await.unwrap();
                                }

                                let (entered, entering) = oneshot::channel();
                                let workers = context.shared.blocking.clone();
                                let child = context.child("refused").shared(true);
                                let label =
                                    Label::task(child.name.clone(), Execution::Shared(true));
                                let running = context
                                    .shared
                                    .metrics
                                    .tasks_running
                                    .get_or_create(&label)
                                    .clone();

                                let publisher = thread::spawn(move || {
                                    let caller = thread::current().id();
                                    let drop_workers = workers.clone();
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
                                                sibling: Some(sibling),
                                                check: Some(move || {
                                                    let state = drop_workers.state();
                                                    assert_eq!(
                                                        (
                                                            state.reservations,
                                                            state.slots,
                                                            state.threads,
                                                            state.queue.len(),
                                                        ),
                                                        (active + 1, active, active, 0)
                                                    );
                                                }),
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
                                        let panic = result.err().expect(
                                            "refused launch destructor panic must reach its caller",
                                        );
                                        assert_eq!(
                                            extract_panic_message(&*panic),
                                            "refused launch destructor failed"
                                        );
                                    } else {
                                        let handle =
                                            result.expect("refused launch must return handle");
                                        assert!(matches!(
                                            handle.now_or_never(),
                                            Some(Err(Error::Closed))
                                        ));
                                    }

                                    assert_eq!(drops.load(Ordering::SeqCst), 1);
                                    assert!(!polled.load(Ordering::SeqCst));
                                    assert_eq!(running.get(), 0);
                                    {
                                        let state = workers.state();
                                        assert_eq!(
                                            (
                                                state.reservations,
                                                state.slots,
                                                state.threads,
                                                state.queue.len(),
                                            ),
                                            (active, active, active, 0)
                                        );
                                    }
                                    done.send(()).unwrap();
                                });

                                entering.await.unwrap();
                                publisher_tx.send(publisher).unwrap();
                            }
                        });
                    }
                });

                let publisher = publisher_rx.recv_timeout(TEST_TIMEOUT).unwrap();
                publisher.join().unwrap();
                runner.join().unwrap();
                assert_eq!(drops.load(Ordering::SeqCst), 1);
                assert!(!polled.load(Ordering::SeqCst));
            }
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
fn test_completed_dedicated_worker_does_not_close_sibling_registry() {
    Runner::new(config()).start(|context| async move {
        context
            .child("first")
            .dedicated()
            .spawn(|_| async {})
            .await
            .unwrap();

        // Spawning remains available to a later sibling and its own dedicated children.
        let result = context
            .child("second")
            .dedicated()
            .spawn(|context| async move {
                context
                    .child("nested")
                    .dedicated()
                    .spawn(|_| async { 11 })
                    .await
                    .unwrap()
            })
            .await
            .unwrap();

        assert_eq!(result, 11);
    });
}

#[test]
fn test_blocking_tasks_release_their_reservations_between_spawns() {
    Runner::new(config()).start(|context| async move {
        for _ in 0..8 {
            context
                .child("finished")
                .shared(true)
                .spawn(|_| async {})
                .await
                .unwrap();

            // Handle completion can precede worker cleanup. Wait for the
            // reservation to be released before checking another spawn for
            // accumulated reservations.
            poll_fn(|cx| {
                if context.shared.blocking.state().reservations == 0 {
                    Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
        }
    });
}

/// Wait until `done` holds for the runner's blocking pool, polling again
/// after every other piece of work on the root's worker. Panics if it does not
/// hold within [`TEST_TIMEOUT`].
async fn until_blocking(context: &Context, done: impl Fn(&blocking::State) -> bool) {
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

/// Wait until every blocking task has released its reservation and every
/// blocking thread that holds a slot waits idle.
async fn until_blocking_idle(context: &Context) {
    until_blocking(context, |state| {
        state.reservations == 0 && state.idle.len() == state.slots
    })
    .await;
}

/// A receive of one byte on `fd`, without a deadline, registered on the current
/// worker.
fn register_recv(fd: Arc<OwnedFd>) -> Operation {
    Operation::register(Request::Recv(RecvRequest {
        fd,
        buf: IoBufMut::with_capacity(1),
        offset: 0,
        len: 1,
        exact: true,
        deadline: None,
    }))
}

#[test]
fn test_concurrent_blocking_tasks_perform_storage_io() {
    let cfg = config().with_worker_threads(NZUsize!(2));
    let directory = cfg.storage_directory().clone();
    let (registry, shared) = Runner::new(cfg).start(|context| async move {
        // Hold every task until all have started, so each runs on a thread of
        // its own.
        let tasks = 8;
        let started = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..tasks as u8)
            .map(|index| {
                let started = started.clone();
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(move |context| async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        spin_until(|| started.load(Ordering::SeqCst) == tasks, "every task");
                        assert!(!Local::current().unwrap().borrow().has_driver());
                        let (blob, _) = context.open("partition", &[index]).await.unwrap();
                        for round in 0..16u64 {
                            blob.write_at(round * 8, vec![index; 8], WriteOptions::default())
                                .await
                                .unwrap();
                        }

                        blob.sync().await.unwrap();
                        let data = blob.read_at(8, 8, ReadOptions::default()).await.unwrap();
                        assert_eq!(data.coalesce().as_ref(), &[index; 8]);
                        thread::current().id()
                    })
            })
            .collect();

        let mut threads = HashSet::new();
        for handle in handles {
            threads.insert(handle.await.unwrap());
        }

        assert_eq!(threads.len(), tasks);
        (
            context.shared.blocking.clone(),
            Arc::downgrade(&context.shared),
        )
    });

    // The blocking I/O worker stopped and released its services before the
    // runner returned.
    let state = registry.state();
    assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
    assert!(shared.upgrade().is_none());
    fs::remove_dir_all(directory).unwrap();
}

/// The name of the current thread.
fn thread_name() -> Option<String> {
    thread::current().name().map(str::to_string)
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

/// Dropping a blocking operation after the blocking I/O worker admits it sends
/// a release that cancels the request and drops its descriptor.
#[test]
fn test_release_queued_behind_admission_retires_the_request() {
    Runner::new(config()).start(|context| async move {
        let (socket, _peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let fd: Arc<OwnedFd> = Arc::new(socket.into());
        let held = fd.clone();
        context
            .child("blocking")
            .shared(true)
            .spawn(move |context| async move {
                let recv = register_recv(fd);
                spin_until(
                    || context.shared.pending_operations.get() == 1,
                    "the admission",
                );

                drop(recv);
            })
            .await
            .unwrap();

        // The released request retires and drops the socket descriptor.
        until_blocking(&context, |_| {
            Arc::strong_count(&held) == 1 && context.shared.pending_operations.get() == 0
        })
        .await;
    });
}

#[test]
fn test_receive_dropped_before_its_admission_reaches_no_socket() {
    Runner::new(config()).start(|context| async move {
        context
            .child("blocking")
            .shared(true)
            .spawn(|_| async move {
                // Hold the blocking I/O worker, so it takes the requests below
                // in one batch and applies them over more than one turn.
                let (_held, waking, release) = wake_blocking_io(true, false);
                waking.recv_timeout(TEST_TIMEOUT).unwrap();

                // Receives with a byte waiting, each dropped once the next has
                // registered, so a turn ends between some admission and its
                // release.
                let mut sockets = Vec::new();
                let mut previous = None;
                for _ in 0..BATCH_SIZE {
                    let (socket, mut peer) = UnixStream::pair().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    peer.write_all(b"x").unwrap();
                    sockets.push((socket.try_clone().unwrap(), peer));
                    drop(previous.replace(register_recv(Arc::new(socket.into()))));
                }

                drop(previous);
                drop(release);

                // A later receive completes once the worker has applied every
                // release, and none of the dropped receives took its byte.
                let (socket, mut peer) = UnixStream::pair().unwrap();
                socket.set_nonblocking(true).unwrap();
                peer.write_all(b"x").unwrap();
                register_recv(Arc::new(socket.into())).await.unwrap();
                for (mut socket, _peer) in sockets {
                    assert_eq!(socket.read(&mut [0; 1]).unwrap(), 1);
                }
            })
            .await
            .unwrap();
    });
}

#[test]
fn test_escaped_operation_closes_with_its_task_and_detached_sync_survives() {
    let cfg = config();
    let directory = cfg.storage_directory().clone();
    Runner::new(cfg).start(|context| async move {
        let (socket, _peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let fd: Arc<OwnedFd> = Arc::new(socket.into());
        let (recv, sync) = context
            .child("blocking")
            .shared(true)
            .spawn(move |context| async move {
                let mut recv = register_recv(fd);
                assert!(futures::poll!(&mut recv).is_pending());
                let (blob, _) = context.open("partition", b"sync").await.unwrap();
                blob.write_at(0, b"dirty", WriteOptions::default())
                    .await
                    .unwrap();

                let sync = blob.start_sync().await;
                (recv, sync)
            })
            .await
            .unwrap();

        // The receive that escaped its task reports closure here, on a pool
        // worker, while the detached sync outlives the task.
        assert!(matches!(recv.await, Err(Error::Closed)));
        sync.await.unwrap();
    });

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn test_ending_blocking_task_wakes_an_escaped_operations_observer() {
    Runner::new(config()).start(|context| async move {
        let (socket, _peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let fd: Arc<OwnedFd> = Arc::new(socket.into());
        let observed = fd.clone();
        let (escaped, escaping) = oneshot::channel();
        let (end, ending) = mpsc::channel::<()>();
        let task = context
            .child("blocking")
            .shared(true)
            .spawn(move |_| async move {
                assert!(escaped.send(register_recv(fd)).is_ok());
                ending.recv_timeout(TEST_TIMEOUT).unwrap();
            });

        // The root waits for the receive while its task still runs, and waits
        // until the blocking I/O worker has admitted it.
        let mut recv = escaping.await.unwrap();
        let (woken, waking) = mpsc::channel();
        let waker = Waker::from(Arc::new(HoldingWaker {
            woken: Mutex::new(Some(woken)),
            release: None,
            fail: false,
        }));

        let polled = recv.poll_unpin(&mut TaskContext::from_waker(&waker));
        assert!(polled.is_pending());
        until_blocking(&context, |_| context.shared.pending_operations.get() == 1).await;

        // Ending the task sends a release for the admitted receive, and the
        // blocking I/O worker wakes its waker once it applies the release.
        end.send(()).unwrap();
        task.await.unwrap();
        waking.recv_timeout(TEST_TIMEOUT).unwrap();
        assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
        until_blocking(&context, |_| {
            Arc::strong_count(&observed) == 1 && context.shared.pending_operations.get() == 0
        })
        .await;
    });
}

#[test]
fn test_shutdown_drains_writes_handed_over_by_blocking_tasks() {
    let cfg = config();
    let directory = cfg.storage_directory().clone();
    Runner::new(cfg).start(|context| async move {
        let (entered, entering) = oneshot::channel();
        context
            .child("blocking")
            .shared(true)
            .spawn(move |context| async move {
                let (blob, _) = context.open("partition", b"late").await.unwrap();
                for index in 0..300u64 {
                    // Dropped after registration, so the blocking I/O worker
                    // finishes it without an observer, unless it already has.
                    let write = blob.write_at(index * 7, b"durable", WriteOptions::SYNC);
                    assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                }

                entered.send(()).unwrap();
                pending::<()>().await;
            });

        entering.await.unwrap();
    });

    let bytes = fs::read(
        directory
            .join("partition")
            .join(commonware_formatting::hex(b"late")),
    )
    .unwrap();
    let data = &bytes[bytes.len() - 300 * 7..];
    for chunk in data.chunks(7) {
        assert_eq!(chunk, b"durable");
    }

    fs::remove_dir_all(directory).unwrap();
}

/// The blocking I/O worker continues serving non-retained reads and retained
/// writes while the runner waits for running blocking tasks after pool cleanup.
#[test]
fn test_blocking_task_io_works_while_the_pool_shuts_down() {
    /// Waker that signals once worker zero closes its I/O during pool cleanup.
    struct ClosingWaker(Mutex<Option<mpsc::Sender<()>>>);

    impl Wake for ClosingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            if let Some(closing) = self.0.lock().take() {
                let _ = closing.send(());
            }
        }
    }

    let cfg = config();
    let directory = cfg.storage_directory().clone();
    let kept = Arc::new(Mutex::new(None));
    let slot = kept.clone();
    let read_outcome = Arc::new(Mutex::new(None));
    let observed = read_outcome.clone();
    Runner::new(cfg).start(|context| async move {
        let (entered, entering) = oneshot::channel();
        let (closing, closed) = mpsc::channel();
        context
            .child("blocking")
            .shared(true)
            .spawn(move |context| async move {
                let (blob, _) = context.open("partition", b"busy").await.unwrap();
                blob.write_at(0, b"early", WriteOptions::default())
                    .await
                    .unwrap();

                entered.send(()).unwrap();
                closed.recv_timeout(TEST_TIMEOUT).unwrap();
                assert!(context.shared.blocking.state().closed && context.shared.pool.is_stopped());

                // Give a runner that stops the blocking I/O worker before
                // waiting for blocking tasks time to close its mailbox.
                let deadline = Instant::now() + Duration::from_millis(50);
                while context.shared.blocking_io.is_open() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(1));
                }

                // The task is aborted, so read without yielding to confirm the
                // blocking I/O worker still serves non-retained requests.
                let mut read = Box::pin(blob.read_at(0, 5, ReadOptions::default()));
                let bytes = poll_until_ready(&mut read, "the read")
                    .map(|buf| buf.coalesce().as_ref().to_vec());

                *observed.lock() = Some(bytes);

                // A later write is also admitted, and shutdown waits for it.
                // The task is aborted, so it ends at its next poll.
                let _ = blob.write_at(0, b"after", WriteOptions::SYNC).await;
            });

        entering.await.unwrap();

        // Register a silent receive on worker zero and keep it outside the
        // runner, so worker zero's cleanup wakes ClosingWaker right before
        // waiting for blocking tasks.
        let (socket, peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut recv = register_recv(Arc::new(socket.into()));
        let waker = Waker::from(Arc::new(ClosingWaker(Mutex::new(Some(closing)))));
        assert!(
            recv.poll_unpin(&mut TaskContext::from_waker(&waker))
                .is_pending()
        );

        *slot.lock() = Some((recv, peer));
    });

    drop(kept);
    assert_eq!(
        read_outcome.lock().take().and_then(Result::ok).as_deref(),
        Some(b"early".as_slice()),
        "the blocking I/O worker stopped while a blocking task still ran"
    );

    let bytes = fs::read(
        directory
            .join("partition")
            .join(commonware_formatting::hex(b"busy")),
    )
    .unwrap();
    assert!(bytes.ends_with(b"after"));
    fs::remove_dir_all(directory).unwrap();
}

/// Runner shutdown handles a completed blocking task with an escaped receive,
/// active blocking tasks with live receives and dropped sync writes, and
/// queued blocking tasks behind the thread limit at the same time.
#[test]
fn test_blocking_io_across_shutdown() {
    let cfg = config()
        .with_worker_threads(NZUsize!(2))
        .with_max_blocking_threads(NZU32!(2));

    let directory = cfg.storage_directory().clone();
    let drops = Arc::new(AtomicUsize::new(0));
    let queued_drops = drops.clone();
    let (socket, _peer) = UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    let fd: Arc<OwnedFd> = Arc::new(socket.into());
    let (registry, shared) = Runner::new(cfg).start(move |context| async move {
        // One task finishes before shutdown, leaving an escaped receive and a
        // dropped sync write behind.
        let completed_fd = fd.clone();
        let (escaped_tx, escaped_rx) = oneshot::channel();
        context
            .child("completed")
            .shared(true)
            .spawn(move |context| async move {
                let (blob, _) = context.open("partition", b"completed").await.unwrap();
                blob.write_at(0, b"done", WriteOptions::default())
                    .await
                    .unwrap();

                let write = blob.write_at(0, b"sync0", WriteOptions::SYNC);
                assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                drop(register_recv(completed_fd.clone()));
                assert!(escaped_tx.send(register_recv(completed_fd)).is_ok());
            })
            .await
            .unwrap();

        assert!(matches!(
            escaped_rx.await.unwrap().await,
            Err(Error::Closed)
        ));

        // Two tasks occupy both blocking threads during shutdown, one with a
        // live receive and a dropped sync write in flight.
        let (active_entered, active_entering) = oneshot::channel();
        let active_fd = fd.clone();
        context
            .child("active")
            .shared(true)
            .spawn(move |context| async move {
                let (blob, _) = context.open("partition", b"active").await.unwrap();
                blob.write_at(0, b"live", WriteOptions::default())
                    .await
                    .unwrap();

                let write = blob.write_at(0, b"sync1", WriteOptions::SYNC);
                assert!(matches!(write.now_or_never(), None | Some(Ok(()))));
                let _recv = register_recv(active_fd);
                active_entered.send(()).unwrap();
                pending::<()>().await;
            });

        let (holder_entered, holder_entering) = oneshot::channel();
        context
            .child("holder")
            .shared(true)
            .spawn(move |_| async move {
                holder_entered.send(()).unwrap();
                pending::<()>().await;
            });

        active_entering.await.unwrap();
        holder_entering.await.unwrap();

        // More tasks wait in the blocking queue when shutdown begins.
        for _ in 0..64 {
            let payload = DropCount(queued_drops.clone());
            context
                .child("queued")
                .shared(true)
                .spawn(move |_| async move {
                    let _payload = payload;
                    pending::<()>().await;
                });
        }

        assert_eq!(context.shared.blocking.state().queue.len(), 64);
        (
            context.shared.blocking.clone(),
            Arc::downgrade(&context.shared),
        )
    });

    assert_eq!(drops.load(Ordering::SeqCst), 64);
    let state = registry.state();
    assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
    assert!(state.idle.is_empty() && state.queue.is_empty());
    assert!(shared.upgrade().is_none());

    for (name, expected) in [(b"completed".as_slice(), b"sync0"), (b"active", b"sync1")] {
        let bytes = fs::read(
            directory
                .join("partition")
                .join(commonware_formatting::hex(name)),
        )
        .unwrap();
        assert!(bytes.ends_with(expected));
    }

    fs::remove_dir_all(directory).unwrap();
}

/// A waker that the blocking I/O worker wakes with a receive's result. It
/// reports the wake, holds the worker until released, if given a release, and
/// then fails the worker, if asked to.
struct HoldingWaker {
    /// Reports the first wake.
    woken: Mutex<Option<mpsc::Sender<()>>>,
    /// Holds the waking worker until the test sends on it or drops it.
    release: Option<Mutex<mpsc::Receiver<()>>>,
    /// Whether the wake then fails the waking worker.
    fail: bool,
}

impl Wake for HoldingWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let Some(woken) = self.woken.lock().take() else {
            return;
        };

        let _ = woken.send(());
        if let Some(release) = &self.release {
            let _ = release.lock().recv_timeout(TEST_TIMEOUT);
        }

        assert!(!self.fail, "blocking I/O waker failed");
    }
}

/// On a blocking task, register a receive on a new socket and poll it with a
/// [`HoldingWaker`], then complete it, so the blocking I/O worker wakes that
/// waker. Returns the pending receive, the channel that reports the wake, and
/// the release of a holding waker.
fn wake_blocking_io(
    hold: bool,
    fail: bool,
) -> (Operation, mpsc::Receiver<()>, Option<mpsc::Sender<()>>) {
    let (socket, mut peer) = UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    let (woken, waking) = mpsc::channel();
    let (release, released) = if hold {
        let (release, released) = mpsc::channel();
        (Some(release), Some(Mutex::new(released)))
    } else {
        (None, None)
    };

    let waker = Waker::from(Arc::new(HoldingWaker {
        woken: Mutex::new(Some(woken)),
        release: released,
        fail,
    }));

    // Without data, the receive cannot complete before this poll installs the
    // waker.
    let mut recv = register_recv(Arc::new(socket.into()));
    let polled = Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker));
    assert!(polled.is_pending());
    peer.write_all(b"x").unwrap();
    (recv, waking, release)
}

/// A first failure of the blocking I/O worker during shutdown cleanup, after
/// the root and every blocking task have ended, still fails the runner even
/// when task panics are caught.
#[test]
fn test_blocking_io_worker_cleanup_failure_fails_the_runner() {
    /// Waker that registers a second receive on the blocking I/O worker itself,
    /// with a panicking observer that only cleanup closure wakes.
    struct Register(mpsc::Sender<(Operation, UnixStream)>);

    impl Wake for Register {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let (socket, peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let (woken, _) = mpsc::channel();
            let waker = Waker::from(Arc::new(HoldingWaker {
                woken: Mutex::new(Some(woken)),
                release: None,
                fail: true,
            }));

            let mut recv = register_recv(Arc::new(socket.into()));
            assert!(
                recv.poll_unpin(&mut TaskContext::from_waker(&waker))
                    .is_pending()
            );

            assert!(self.0.send((recv, peer)).is_ok());
        }
    }

    // Keep the second receive and its peer outside the runner so only driver
    // closure during blocking::IoWorker::stop wakes its failing observer.
    let kept = Arc::new(Mutex::new(None));
    let slot = kept.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    let (send, signal) = mpsc::channel();
                    let waker = Waker::from(Arc::new(Register(send)));
                    let (socket, mut peer) = UnixStream::pair().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    let mut recv = register_recv(Arc::new(socket.into()));
                    assert!(
                        recv.poll_unpin(&mut TaskContext::from_waker(&waker))
                            .is_pending()
                    );

                    peer.write_all(b"x").unwrap();
                    *slot.lock() = Some(signal.recv_timeout(TEST_TIMEOUT).unwrap());
                })
                .await
                .unwrap();

            42
        })
    }));

    let panic = result.expect_err("a blocking I/O worker cleanup failure must fail the runner");
    assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
    let (recv, _peer) = kept.lock().take().unwrap();
    assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
}

/// A failed blocking I/O worker admits writes already taken into its inbox
/// before writes still queued in its mailbox, and in send order within each.
/// It also finishes a queued resize and detached sync.
#[test]
fn test_failed_blocking_io_worker_finishes_queued_writes_in_send_order() {
    // One storage request in flight, so writes to one offset land in the order
    // the worker admits them.
    let cfg = config()
        .with_catch_panics(true)
        .with_storage_queue_depth(NZU32!(1));

    let directory = cfg.storage_directory().clone();
    let partition = directory.join("partition");
    let sized_path = partition.join(commonware_formatting::hex(b"sized"));
    let task_path = sized_path.clone();

    // Keep the detached sync's handle outside the runner, whose failure aborts
    // the task.
    let (synced, syncing) = mpsc::channel();
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(cfg).start(|context| async move {
            context
                .child("blocking")
                .shared(true)
                .spawn(move |context| async move {
                    let (blob, _) = context.open("partition", b"queued").await.unwrap();
                    let (sized, _) = context.open("partition", b"sized").await.unwrap();
                    let header_len = fs::metadata(&task_path).unwrap().len();

                    // Hold the worker once so it takes the next batch together.
                    let (_held, waking, release) = wake_blocking_io(true, false);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();

                    // Fill more than one turn's batch: a stale forward whose
                    // drop pauses and then fails the worker, padding up to
                    // BATCH_SIZE, and an older write that stays in the taken
                    // inbox across that pause.
                    let mailbox = &context.shared.blocking_io;
                    let (woken, failing) = mpsc::channel();
                    let (fail, failed) = mpsc::channel::<()>();
                    let waker = Waker::from(Arc::new(HoldingWaker {
                        woken: Mutex::new(Some(woken)),
                        release: Some(Mutex::new(failed)),
                        fail: true,
                    }));

                    let (sender, mut receiver) = oneshot::channel();
                    assert!(
                        receiver
                            .poll_unpin(&mut TaskContext::from_waker(&waker))
                            .is_pending()
                    );

                    assert!(
                        mailbox
                            .send(Message::Forward(stale_waiter(), sender))
                            .is_ok()
                    );

                    for _ in 1..BATCH_SIZE {
                        assert!(mailbox.send(Message::Cancel(stale_waiter())).is_ok());
                    }

                    assert!(
                        blob.write_at(0, b"older", WriteOptions::default())
                            .now_or_never()
                            .is_none()
                    );

                    // Let the worker take the batch, apply BATCH_SIZE messages,
                    // and pause in the failing waker with the older write still
                    // in its inbox.
                    drop(release);
                    failing.recv_timeout(TEST_TIMEOUT).unwrap();
                    assert!(!mailbox.has_mail());

                    // Queue two distinguishable writes, a discarded read, a
                    // resize, and a detached sync in the mailbox behind the
                    // paused worker, then fail it.
                    for data in [b"after", b"newer"] {
                        let write = blob.write_at(0, data, WriteOptions::default());
                        assert!(write.now_or_never().is_none());
                    }

                    let read = blob.read_at(0, 5, ReadOptions::default());
                    assert!(read.now_or_never().is_none());
                    assert!(sized.resize(12345).now_or_never().is_none());
                    synced.send((header_len, blob.start_sync().await)).unwrap();
                    drop(fail);
                    pending::<()>().await;
                });

            pending::<()>().await;
        })
    }));

    let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
    assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));

    // The failed worker's cleanup admitted the write left in its inbox before
    // the writes queued in its mailbox, and those mailbox writes in send order.
    let bytes = fs::read(partition.join(commonware_formatting::hex(b"queued"))).unwrap();
    assert_eq!(&bytes[bytes.len() - 5..], b"newer");

    // It also finished the resize and the sync.
    let (header_len, sync) = syncing.recv_timeout(TEST_TIMEOUT).unwrap();
    let sized_len = fs::metadata(&sized_path).unwrap().len();
    assert_eq!(sized_len, header_len + 12345);
    assert!(matches!(sync.now_or_never(), Some(Ok(()))));
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn test_failed_blocking_io_worker_destroys_a_discarded_request_and_its_observer_separately() {
    // Bytes whose destruction is recorded, then fails.
    struct FailingBytes(Arc<AtomicBool>);

    impl AsRef<[u8]> for FailingBytes {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Drop for FailingBytes {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            panic!("discarded request destructor failed");
        }
    }

    // A waker that counts its wakes and fails each.
    #[derive(Default)]
    struct FailingWaker(AtomicUsize);

    impl Wake for FailingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("discarded observer waker failed");
        }
    }

    // The send outlives its task, which the failure aborts, so its observer
    // still has a receiver to wake when the worker's cleanup destroys it.
    let waker = Arc::new(FailingWaker::default());
    let kept = Arc::new(Mutex::new(None));
    let destroyed = Arc::new(AtomicBool::new(false));
    let result = catch_unwind(AssertUnwindSafe(|| {
        let waker = waker.clone();
        let kept = kept.clone();
        let destroyed = destroyed.clone();
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    let (_recv, waking, release) = wake_blocking_io(true, true);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();

                    // The worker is held, so this send queues in its mailbox,
                    // and its failure discards the send before it takes it.
                    let (socket, _peer) = UnixStream::pair().unwrap();
                    let bytes = Bytes::from_owner(FailingBytes(destroyed));
                    let bufs = IoBufs::from(IoBuf::from(bytes));
                    let mut send = Operation::register(Request::Send(SendRequest {
                        fd: Arc::new(socket.into()),
                        write: bufs.into(),
                        deadline: None,
                    }));

                    let waker = Waker::from(waker);
                    let polled = Pin::new(&mut send).poll(&mut TaskContext::from_waker(&waker));
                    assert!(polled.is_pending());
                    *kept.lock() = Some(send);
                    drop(release);
                    pending::<()>().await;
                });

            pending::<()>().await;
        })
    }));

    let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
    assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));

    // Destroying the request failed, and destroying its observer still woke the
    // send, outside that failure's unwind.
    assert!(destroyed.load(Ordering::SeqCst));
    assert_eq!(waker.0.load(Ordering::SeqCst), 1);
    drop(kept);
}

/// Discarded proxy messages are destroyed outside any borrow of `Local`, and a
/// queued release for a discarded admission is dropped without panicking.
#[test]
fn test_failed_blocking_io_worker_disposes_discarded_proxy_messages_unborrowed() {
    // Bytes whose destructor mutably borrows the closing worker's Local.
    struct BorrowBytes(Arc<AtomicBool>);

    impl AsRef<[u8]> for BorrowBytes {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Drop for BorrowBytes {
        fn drop(&mut self) {
            Local::with_current(|local| {
                assert!(local.expect("worker TLS must stay installed").is_closing());
            });
            self.0.store(true, Ordering::SeqCst);
        }
    }

    // A waker whose wake mutably borrows the closing worker's Local.
    struct BorrowWaker(Arc<AtomicBool>);

    impl Wake for BorrowWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            Local::with_current(|local| {
                assert!(local.expect("worker TLS must stay installed").is_closing());
            });
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let kept = Arc::new(Mutex::new(None));
    let destroyed = Arc::new(AtomicBool::new(false));
    let woken = Arc::new(AtomicBool::new(false));
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kept = kept.clone();
        let destroyed = destroyed.clone();
        let woken = woken.clone();
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    let (_recv, waking, release) = wake_blocking_io(true, true);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();

                    // Queue a non-retained send whose request destructor and
                    // observer waker both borrow Local mutably on disposal.
                    let (socket, _peer) = UnixStream::pair().unwrap();
                    let bytes = Bytes::from_owner(BorrowBytes(destroyed));
                    let bufs = IoBufs::from(IoBuf::from(bytes));
                    let mut send = Operation::register(Request::Send(SendRequest {
                        fd: Arc::new(socket.into()),
                        write: bufs.into(),
                        deadline: None,
                    }));

                    let waker = Waker::from(Arc::new(BorrowWaker(woken)));
                    let polled = Pin::new(&mut send).poll(&mut TaskContext::from_waker(&waker));
                    assert!(polled.is_pending());
                    *kept.lock() = Some(send);

                    // Also queue a non-retained send and immediately drop it so
                    // both its admission and its ticket release wait in the
                    // mailbox behind the paused worker.
                    let (other, _other_peer) = UnixStream::pair().unwrap();
                    let dropped = Operation::register(Request::Send(SendRequest {
                        fd: Arc::new(other.into()),
                        write: IoBufs::from(IoBuf::from(b"y".as_slice())).into(),
                        deadline: None,
                    }));

                    drop(dropped);
                    drop(release);
                    pending::<()>().await;
                });

            pending::<()>().await;
        })
    }));

    let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
    assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
    assert!(destroyed.load(Ordering::SeqCst));
    assert!(woken.load(Ordering::SeqCst));
    drop(kept);
}

/// A failed blocking I/O worker reports its drive failure before waiting for
/// retained operations to finish during cleanup, so the root does not wait for
/// an unbounded retained sync before learning of the failure.
#[test]
fn test_failed_blocking_io_worker_reports_before_its_cleanup_finishes() {
    /// Signals when the runner's root is interrupted and dropped.
    struct SignalOnDrop(mpsc::Sender<()>);

    impl Drop for SignalOnDrop {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    // Hold the file's permit so a retained sync blocks blocking I/O cleanup
    // until the root is interrupted or the fallback timeout elapses.
    let (directory, file) = make_file("report_before_cleanup");
    let permit = file.gate().clone().try_lock_owned().unwrap();
    let (armed, arming) = mpsc::channel::<()>();
    let (ended, ending) = mpsc::channel::<()>();
    let holder = thread::spawn(move || {
        let _ = arming.recv_timeout(TEST_TIMEOUT);
        let reported = ending.recv_timeout(TEST_TIMEOUT).is_ok();
        drop(permit);
        reported
    });

    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            let _notify = SignalOnDrop(ended);
            context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    let sync = start_sync(SyncRequest::new(file));
                    let (_recv, waking, _) = wake_blocking_io(false, true);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();
                    let _ = armed.send(());
                    pending::<()>().await;
                    drop(sync);
                });

            pending::<()>().await;
        })
    }));

    let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
    assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
    assert!(
        holder.join().unwrap(),
        "the root learned of the failure only after the worker's cleanup"
    );

    fs::remove_dir_all(directory).unwrap();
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

#[test]
fn test_runner_waits_for_the_blocking_io_worker() {
    let (metadata, received) = mpsc::channel();
    let runner = thread::spawn(move || {
        Runner::new(config()).start(|context| async move {
            // The blocking I/O worker stays held in a wake after the task ends.
            let release = context
                .child("blocking")
                .shared(true)
                .spawn(move |_| async move {
                    let (recv, waking, release) = wake_blocking_io(true, false);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();
                    drop(recv);
                    release
                })
                .await
                .unwrap();

            metadata
                .send((
                    release,
                    context.shared.blocking.clone(),
                    Arc::downgrade(&context.shared),
                ))
                .unwrap();
        });
    });

    // Every task and blocking thread is gone, but the runner cannot return
    // while the blocking I/O worker lives.
    let (release, registry, shared) = received.recv_timeout(TEST_TIMEOUT).unwrap();
    spin_until(
        || {
            let state = registry.state();
            state.closed && state.reservations == 0 && state.threads == 0
        },
        "the blocking threads' exit",
    );

    thread::sleep(Duration::from_millis(50));
    assert!(!runner.is_finished());
    assert!(shared.upgrade().is_some());

    drop(release);
    runner.join().unwrap();
    assert!(shared.upgrade().is_none());
}

#[test]
fn test_failed_blocking_io_worker_closes_blocking_tasks_io() {
    let cfg = config().with_catch_panics(true);
    let directory = cfg.storage_directory().clone();
    let (observed, observe) = mpsc::channel();
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(cfg).start(|context| async move {
            // A blocking task that makes its first request only once the
            // blocking I/O worker has failed.
            let (socket, _peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let (go, going) = mpsc::channel::<()>();
            let (entered, entering) = oneshot::channel();
            context
                .child("late")
                .shared(true)
                .spawn(move |_| async move {
                    entered.send(()).unwrap();
                    going.recv_timeout(TEST_TIMEOUT).unwrap();
                    let recv = register_recv(fd);
                    let closed = matches!(recv.now_or_never(), Some(Err(Error::Closed)));
                    observed.send(closed).unwrap();
                });

            entering.await.unwrap();

            // Another blocking task fails the blocking I/O worker, and lets the
            // first make its request once the worker has closed.
            context
                .child("failing")
                .shared(true)
                .spawn(move |context| async move {
                    // A blob with a write to sync, and receives that wait.
                    let (blob, _) = context.open("partition", b"failing").await.unwrap();
                    blob.write_at(0, b"dirty", WriteOptions::default())
                        .await
                        .unwrap();

                    let mut waiting = Vec::new();
                    for _ in 0..2 {
                        let (socket, peer) = UnixStream::pair().unwrap();
                        socket.set_nonblocking(true).unwrap();
                        waiting.push((register_recv(Arc::new(socket.into())), peer));
                    }

                    // The failed worker closes its mailbox and the receives it
                    // observed, and dropping the other is harmless. Polling
                    // without awaiting keeps the task from yielding to the
                    // abort that the failure starts.
                    let (_recv, _waking, _) = wake_blocking_io(false, true);
                    let (mut closed, _peer) = waiting.pop().unwrap();
                    let result = poll_until_ready(&mut closed, "the failed worker's closure");
                    assert!(matches!(result, Err(Error::Closed)));
                    drop(waiting);
                    spin_until(
                        || !context.shared.blocking_io.is_open(),
                        "the failed worker's closed mailbox",
                    );

                    // Requests and syncs now report closure at once.
                    let (socket, _peer) = UnixStream::pair().unwrap();
                    let recv = register_recv(Arc::new(socket.into()));
                    assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
                    let synced = blob.start_sync().await.now_or_never();
                    assert!(matches!(synced, Some(Err(Error::Closed))));

                    go.send(()).unwrap();
                    pending::<()>().await;
                });

            pending::<()>().await;
        })
    }));

    let panic = result.expect_err("a blocking I/O worker failure must fail the runner");
    assert!(extract_panic_message(&*panic).contains("blocking I/O waker failed"));
    assert!(observe.recv_timeout(TEST_TIMEOUT).unwrap());
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn test_released_ticket_reports_closure_before_the_worker_applies_it() {
    Runner::new(config()).start(|context| async move {
        let (socket, _peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let fd: Arc<OwnedFd> = Arc::new(socket.into());
        let observed = fd.clone();
        let (recv, held, release) = context
            .child("blocking")
            .shared(true)
            .spawn(move |_| async move {
                // Hold the blocking I/O worker, so it applies no release until
                // it is let go.
                let (held, waking, release) = wake_blocking_io(true, false);
                waking.recv_timeout(TEST_TIMEOUT).unwrap();

                // A receive that escapes the task.
                let mut recv = register_recv(fd);
                assert!(futures::poll!(&mut recv).is_pending());
                (recv, held, release)
            })
            .await
            .unwrap();

        // The task's end released the receive's ticket, which reports closure
        // at once, while the held worker has not applied the release. The
        // handle can complete before the task's worker closes.
        until_blocking(&context, |state| state.reservations == 0).await;
        let mut recv = recv;
        assert!(matches!(
            futures::poll!(&mut recv),
            Poll::Ready(Err(Error::Closed))
        ));

        drop(release);
        drop(held);

        // The release flag set when the task ended retires the receive and its
        // socket at admission, before the worker stages it.
        until_blocking(&context, |_| Arc::strong_count(&observed) == 1).await;
    });
}

#[test]
fn test_escaped_operation_discards_a_result_that_arrived_unobserved() {
    Runner::new(config()).start(|context| async move {
        let (recv, _waking) = context
            .child("blocking")
            .shared(true)
            .spawn(move |_| async move {
                // Wait until the result is in the operation's channel.
                let (recv, waking, _) = wake_blocking_io(false, false);
                waking.recv_timeout(TEST_TIMEOUT).unwrap();
                (recv, waking)
            })
            .await
            .unwrap();

        // The task ended before the result was observed, so the operation
        // reports closure, as one registered on a worker that closes does. The
        // handle can complete before the task's worker closes.
        until_blocking(&context, |state| state.reservations == 0).await;
        assert!(matches!(recv.await, Err(Error::Closed)));
    });
}

/// A waker whose destruction records whether its thread was unwinding, then
/// fails.
struct FailingDropWaker(Arc<Mutex<Option<bool>>>);

// The destructor performs the callback, which Waker::noop cannot model.
#[allow(clippy::manual_noop_waker)]
impl Wake for FailingDropWaker {
    fn wake(self: Arc<Self>) {}
}

impl Drop for FailingDropWaker {
    fn drop(&mut self) {
        *self.0.lock() = Some(thread::panicking());
        panic!("observer waker destructor failed");
    }
}

/// Polls an operation once more when dropped, with a waker other than its
/// last poll's, and records whether the operation reported closure.
struct FinalPoll(Operation, Arc<AtomicBool>);

impl Drop for FinalPoll {
    fn drop(&mut self) {
        let polled = self
            .0
            .poll_unpin(&mut TaskContext::from_waker(Waker::noop()));

        let closed = matches!(polled, Poll::Ready(Err(Error::Closed)));
        self.1.store(closed, Ordering::SeqCst);
    }
}

/// A blocking task that panics drops its pending operations during the unwind,
/// which destroys the wakers that observe them. A panic of such a waker's
/// destructor must not abort the process.
#[test]
fn test_blocking_task_unwind_contains_a_pending_operations_waker_destructor() {
    Runner::new(config().with_catch_panics(true)).start(|context| async move {
        let unwinding = Arc::new(Mutex::new(None));
        let observed = unwinding.clone();
        let task = context
            .child("blocking")
            .shared(true)
            .spawn(move |_| async move {
                // Hold the blocking I/O worker until the unwind has dropped
                // the receive below, so only this thread destroys its waker.
                let (_held, waking, _release) = wake_blocking_io(true, false);
                waking.recv_timeout(TEST_TIMEOUT).unwrap();

                let (socket, _peer) = UnixStream::pair().unwrap();
                socket.set_nonblocking(true).unwrap();
                let mut recv = register_recv(Arc::new(socket.into()));

                // Only the receive's channel holds the waker once the poll
                // returns.
                let waker = Waker::from(Arc::new(FailingDropWaker(observed)));
                let polled = Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker));
                assert!(polled.is_pending());
                drop(waker);
                panic!("blocking task panicked");
            });

        // The task's unwind dropped the receive, and with it the waker.
        assert!(matches!(task.await, Err(Error::Exited)));
        assert_eq!(*unwinding.lock(), Some(true));
    });
}

/// A destructor that polls a pending operation during its blocking task's
/// unwind replaces the waker of the task's poll in the operation's channel,
/// which destroys that waker. A panic of its destructor must not abort the
/// process.
#[test]
fn test_blocking_task_unwind_contains_a_replaced_waker_destructor() {
    Runner::new(config().with_catch_panics(true)).start(|context| async move {
        let unwinding = Arc::new(Mutex::new(None));
        let observed = unwinding.clone();
        let closed = Arc::new(AtomicBool::new(false));
        let reported = closed.clone();
        let task = context
            .child("blocking")
            .shared(true)
            .spawn(move |_| async move {
                let (socket, _peer) = UnixStream::pair().unwrap();
                socket.set_nonblocking(true).unwrap();
                let mut recv = register_recv(Arc::new(socket.into()));
                let waker = Waker::from(Arc::new(FailingDropWaker(observed)));
                let polled = Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker));
                assert!(polled.is_pending());
                drop(waker);

                // The unwind polls the receive before the peer closes.
                let _poll = FinalPoll(recv, reported);
                panic!("blocking task panicked");
            });

        // The contained failure released the receive, which reported closure.
        assert!(matches!(task.await, Err(Error::Exited)));
        assert_eq!(*unwinding.lock(), Some(true));
        assert!(closed.load(Ordering::SeqCst));
    });
}

/// An operation that escaped its blocking task destroys the waker its channel
/// holds when polled after the task has ended. A poll during an unwind, as a
/// destructor makes, must not abort the process when that waker's destructor
/// panics.
#[test]
fn test_escaped_operation_polled_during_an_unwind_contains_its_waker_destructor() {
    let unwinding = Arc::new(Mutex::new(None));
    let observed = unwinding.clone();
    let (recv, _peer) = Runner::new(config()).start(|context| async move {
        context
            .child("blocking")
            .shared(true)
            .spawn(move |_| async move {
                let (socket, peer) = UnixStream::pair().unwrap();
                socket.set_nonblocking(true).unwrap();
                let mut recv = register_recv(Arc::new(socket.into()));
                let waker = Waker::from(Arc::new(FailingDropWaker(observed)));
                let polled = Pin::new(&mut recv).poll(&mut TaskContext::from_waker(&waker));
                assert!(polled.is_pending());
                (recv, peer)
            })
            .await
            .unwrap()
    });

    // The end of the task released the receive, and its channel still holds
    // the waker.
    assert_eq!(*unwinding.lock(), None);
    let closed = Arc::new(AtomicBool::new(false));
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _poll = FinalPoll(recv, closed.clone());
        panic!("unwinding");
    }))
    .unwrap_err();

    assert_eq!(extract_panic_message(&*panic), "unwinding");
    assert_eq!(*unwinding.lock(), Some(true));
    assert!(closed.load(Ordering::SeqCst));
}

#[test]
fn test_reused_blocking_thread_closes_registrations_of_earlier_tasks() {
    let cfg = config();
    let directory = cfg.storage_directory().clone();
    Runner::new(cfg).start(|context| async move {
        // The first task leaves a pending accept, a pending sleep, and a clone
        // of its root's waker behind.
        let (first, accept, sleep, root_waker) = context
            .child("first")
            .shared(true)
            .spawn(|context| async move {
                assert!(!Local::current().unwrap().borrow().has_driver());
                let mut listener = context.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
                let mut accept = async move { listener.accept().await.map(|_| ()) }.boxed();
                let mut sleep = context.sleep(Duration::from_secs(60)).boxed();
                assert!(futures::poll!(&mut accept).is_pending());
                assert!(futures::poll!(&mut sleep).is_pending());
                let root_waker = poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;
                (thread::current().id(), accept, sleep, root_waker)
            })
            .await
            .unwrap();

        until_blocking_idle(&context).await;

        // The next task runs on the same thread. The first task's accept must
        // observe its closed worker rather than reach the new one.
        let second = context
            .child("second")
            .shared(true)
            .spawn(move |context| async move {
                assert!(!Local::current().unwrap().borrow().has_driver());

                // The first root's waker cannot mark this root ready, although
                // the worker waits on the same word.
                poll_fn(|cx| {
                    assert!(!root_waker.will_wake(cx.waker()));
                    root_waker.wake_by_ref();
                    assert!(!Local::current().unwrap().borrow().is_ready());
                    Poll::Ready(())
                })
                .await;

                let (mut accept, mut sleep) = (accept, sleep);
                assert!(matches!(futures::poll!(&mut accept), Poll::Ready(Err(_))));

                // The first task's sleep, polled with this root's waker, finds
                // its timers closed and cannot complete before its deadline.
                let polled = poll_fn(|cx| {
                    Poll::Ready(catch_unwind(AssertUnwindSafe(|| sleep.poll_unpin(cx))))
                })
                .await;
                assert!(polled.is_err());

                // The renewed worker serves this task's own I/O and sleeps.
                let (blob, _) = context.open("partition", b"second").await.unwrap();
                blob.write_at(0, b"second", WriteOptions::SYNC)
                    .await
                    .unwrap();

                context.sleep(Duration::from_millis(1)).await;
                thread::current().id()
            })
            .await
            .unwrap();

        assert_eq!(first, second);
        until_blocking_idle(&context).await;
        let state = context.shared.blocking.state();
        assert_eq!((state.slots, state.threads), (1, 1));
    });

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn test_blocking_io_worker_finishes_writes_of_ended_tasks() {
    let cfg = config();
    let directory = cfg.storage_directory().clone();
    let partition = directory.join("partition");
    Runner::new(cfg).start(|context| async move {
        let mut threads = HashSet::new();
        for round in 0..4u8 {
            let (thread, release, write) = context
                .child("durable")
                .shared(true)
                .spawn(move |context| async move {
                    let (blob, _) = context.open("partition", &[round]).await.unwrap();

                    // Hold the blocking I/O worker, so it admits the write only
                    // once the task has ended.
                    let (_held, waking, release) = wake_blocking_io(true, false);
                    waking.recv_timeout(TEST_TIMEOUT).unwrap();

                    // Register the write, then drop it or let it escape, so the
                    // worker admits it released by its drop or by the end of
                    // the task.
                    let mut write =
                        Box::pin(
                            async move { blob.write_at(0, b"durable", WriteOptions::SYNC).await },
                        );

                    assert!(futures::poll!(&mut write).is_pending());
                    let write = (round % 2 == 1).then_some(write);
                    (thread::current().id(), release, write)
                })
                .await
                .unwrap();

            threads.insert(thread);
            until_blocking_idle(&context).await;
            drop(release);

            // An escaped write reports closure, while its I/O continues.
            if let Some(write) = write {
                assert!(write.await.is_err());
            }
        }

        assert_eq!(threads.len(), 1);
    });

    // Shutdown waited for every write.
    for round in 0..4u8 {
        let bytes = fs::read(partition.join(commonware_formatting::hex(&[round]))).unwrap();
        assert!(bytes.ends_with(b"durable"));
    }

    fs::remove_dir_all(directory).unwrap();
}

/// A blocking thread woken while still listed idle withdraws its idle entry
/// once it takes a task queued without popping it from the idle list.
#[test]
fn test_blocking_thread_that_takes_a_task_while_listed_withdraws() {
    Runner::new(config()).start(|context| async move {
        // One blocking thread, waiting idle.
        context
            .child("first")
            .shared(true)
            .spawn(|_| async {})
            .await
            .unwrap();

        until_blocking_idle(&context).await;

        // Queue a task without taking the thread from the idle list, as a spawn
        // that took another thread leaves it, and wake the thread, as its
        // keep-alive or a late notification does.
        let workers = &context.shared.blocking;
        let (entered, entering) = oneshot::channel();
        let (release, released) = mpsc::channel::<()>();
        let launch = Launch {
            task: Box::pin(async move {
                entered.send(()).unwrap();
                released.recv_timeout(TEST_TIMEOUT).unwrap();
            }),
            shared: context.shared.clone(),
            reservation: workers.reserve().unwrap(),
        };

        {
            let mut state = workers.state();
            assert_eq!(state.idle.len(), 1);
            state.queue.push_back(launch);
            state.idle[0].unpark();
        }

        // The thread runs the task, so it is no longer listed idle.
        entering.await.unwrap();
        assert!(workers.state().idle.is_empty());
        release.send(()).unwrap();
        until_blocking_idle(&context).await;
    });
}

#[test]
fn test_blocking_spawn_wakes_the_most_recently_idle_thread() {
    Runner::new(config()).start(|context| async move {
        // Hold two blocking tasks, so each runs on a thread of its own.
        let mut held = Vec::new();
        for _ in 0..2 {
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel::<()>();
            let handle = context
                .child("held")
                .shared(true)
                .spawn(move |_| async move {
                    entered.send(()).unwrap();
                    released.recv_timeout(TEST_TIMEOUT).unwrap();
                    thread::current().id()
                });

            entering.await.unwrap();
            held.push((release, handle));
        }

        // Release them in order, so the second thread becomes idle last.
        let mut threads = Vec::new();
        for (idle, (release, handle)) in (1..).zip(held) {
            release.send(()).unwrap();
            threads.push(handle.await.unwrap());
            until_blocking(&context, |state| state.idle.len() == idle).await;
        }

        assert_ne!(threads[0], threads[1]);

        let next = context
            .child("next")
            .shared(true)
            .spawn(|_| async { thread::current().id() })
            .await
            .unwrap();

        assert_eq!(next, threads[1]);
    });
}

/// Queued blocking tasks run in submission order when min equals max, and an
/// aborted queued task stays pending with its captures intact until a thread
/// takes and discards it without polling its future.
#[test]
fn test_blocking_tasks_beyond_the_limit_run_in_submission_order() {
    let cfg = config()
        .with_min_blocking_threads(1)
        .with_max_blocking_threads(NZU32!(1));

    Runner::new(cfg).start(|context| async move {
        let (entered, entering) = oneshot::channel();
        let (release, released) = mpsc::channel::<()>();
        let first = context
            .child("first")
            .shared(true)
            .spawn(move |_| async move {
                entered.send(()).unwrap();
                released.recv_timeout(TEST_TIMEOUT).unwrap();
                thread::current().id()
            });

        entering.await.unwrap();

        let order = Arc::new(Mutex::new(Vec::new()));
        let spawn_queued = |index| {
            let order = order.clone();
            context
                .child("queued")
                .shared(true)
                .spawn(move |_| async move {
                    order.lock().push(index);
                    thread::current().id()
                })
        };

        let first_queued = spawn_queued(0);
        let drops = Arc::new(AtomicUsize::new(0));
        let capture = DropCount(drops.clone());
        let polled = Arc::new(AtomicBool::new(false));
        let ran = polled.clone();
        let mut aborted = context
            .child("aborted")
            .shared(true)
            .spawn(move |_| async move {
                let _capture = capture;
                ran.store(true, Ordering::SeqCst);
            });

        let second_queued = spawn_queued(1);
        let third_queued = spawn_queued(2);
        aborted.abort();

        // A dedicated task does not wait for the occupied blocking thread.
        context
            .child("dedicated")
            .dedicated()
            .spawn(|_| async {})
            .await
            .unwrap();

        // While the only blocking thread is occupied, the aborted queued task
        // stays pending and keeps its captures alive.
        assert!(futures::poll!(&mut aborted).is_pending());
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        {
            let state = context.shared.blocking.state();
            assert_eq!((state.slots, state.threads, state.queue.len()), (1, 1, 4));
        }

        release.send(()).unwrap();
        let thread = first.await.unwrap();
        assert!(matches!(aborted.await, Err(Error::Closed)));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(!polled.load(Ordering::SeqCst));
        for handle in [first_queued, second_queued, third_queued] {
            assert_eq!(handle.await.unwrap(), thread);
        }

        assert_eq!(*order.lock(), [0, 1, 2]);
    });
}

#[test]
fn test_idle_blocking_thread_exits_after_its_keep_alive() {
    let keep_alive = Duration::from_millis(20);
    let cfg = config().with_blocking_keep_alive(NZDuration!(keep_alive));
    Runner::new(cfg).start(|context| async move {
        let mut threads = HashSet::new();
        for _ in 0..2 {
            let (thread, last_busy) = context
                .child("blocking")
                .shared(true)
                .spawn(|_| async { (thread::current().id(), Instant::now()) })
                .await
                .unwrap();

            threads.insert(thread);

            // The thread exits only once it has waited idle for its keep-alive.
            until_blocking(&context, |state| {
                state.reservations == 0 && state.threads == 0
            })
            .await;
            let elapsed = last_busy.elapsed();
            assert!(
                elapsed >= keep_alive,
                "idle blocking thread exited after {elapsed:?}, before {keep_alive:?}"
            );

            let state = context.shared.blocking.state();
            assert_eq!((state.slots, state.idle.len()), (0, 0));
        }

        // Each task found no idle thread and started one.
        assert_eq!(threads.len(), 2);
    });
}

/// Thread-local values on a blocking thread persist across tasks without
/// dropping between them, and their destructors run with no worker installed
/// once the thread exits.
#[test]
fn test_blocking_thread_tls_persists_across_tasks_and_drops_on_thread_exit() {
    /// Records the exiting thread and whether worker TLS is already cleared.
    struct TlsGuard {
        dropped: Arc<AtomicBool>,
        done: mpsc::Sender<(ThreadId, bool)>,
    }

    impl Drop for TlsGuard {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
            let _ = self
                .done
                .send((thread::current().id(), Local::current().is_none()));
        }
    }

    thread_local! {
        static TLS: RefCell<Option<(usize, TlsGuard)>> = const { RefCell::new(None) };
    }

    let cfg = config()
        .with_max_blocking_threads(NZU32!(1))
        .with_blocking_keep_alive(NZDuration!(Duration::from_millis(10)));

    Runner::new(cfg).start(|context| async move {
        let dropped = Arc::new(AtomicBool::new(false));
        let guard_dropped = dropped.clone();
        let (drop_tx, drop_rx) = mpsc::channel();
        let (entered, entering) = oneshot::channel();
        let (release, released) = mpsc::channel::<()>();

        // Hold the only blocking thread while queuing the second task so
        // keep-alive cannot expire between them.
        let first = context
            .child("first")
            .shared(true)
            .spawn(move |_| async move {
                TLS.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    assert!(slot.is_none());
                    *slot = Some((
                        1,
                        TlsGuard {
                            dropped: guard_dropped,
                            done: drop_tx,
                        },
                    ));
                });

                entered.send(()).unwrap();
                released.recv_timeout(TEST_TIMEOUT).unwrap();
                thread::current().id()
            });

        entering.await.unwrap();
        let second = context
            .child("second")
            .shared(true)
            .spawn(move |_| async move {
                assert!(!dropped.load(Ordering::SeqCst));
                TLS.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    let (count, _) = slot.as_mut().expect("TLS value must persist across tasks");
                    *count += 1;
                    (thread::current().id(), *count)
                })
            });

        release.send(()).unwrap();
        let first_id = first.await.unwrap();
        let (second_id, count) = second.await.unwrap();
        assert_eq!(second_id, first_id);
        assert_eq!(count, 2);

        // Once the surplus thread reaches its keep-alive and exits, the native
        // TLS destructor runs with no worker installed.
        until_blocking(&context, |state| state.threads == 0).await;
        let (exited_id, worker_cleared) = drop_rx.recv_timeout(TEST_TIMEOUT).unwrap();
        assert_eq!(exited_id, first_id);
        assert!(worker_cleared);
    });
}

#[test]
fn test_keep_alive_past_the_clock_never_expires() {
    // The keep-alive cannot be added to the clock, and the only thread above
    // the minimum waits idle without a deadline.
    let cfg = config()
        .with_max_blocking_threads(NZU32!(1))
        .with_blocking_keep_alive(NZDuration!(Duration::MAX));
    Runner::new(cfg).start(|context| async move {
        let mut threads = HashSet::new();
        for _ in 0..2 {
            let thread = context
                .child("blocking")
                .shared(true)
                .spawn(|_| async { thread::current().id() })
                .await
                .unwrap();

            threads.insert(thread);
            until_blocking_idle(&context).await;
            let state = context.shared.blocking.state();
            assert_eq!((state.slots, state.threads), (1, 1));
        }

        // The idle thread ran the second task.
        assert_eq!(threads.len(), 1);
    });
}

/// An idle blocking thread beyond the minimum keeps its original keep-alive
/// deadline when woken early without a task.
#[test]
fn test_woken_idle_blocking_thread_keeps_its_first_deadline() {
    let keep_alive = Duration::from_millis(60);
    let cfg = config().with_blocking_keep_alive(NZDuration!(keep_alive));
    Runner::new(cfg).start(|context| async move {
        let last_busy = context
            .child("blocking")
            .shared(true)
            .spawn(|_| async { Instant::now() })
            .await
            .unwrap();

        until_blocking_idle(&context).await;

        // Wake the idle thread repeatedly without queuing a task, as a
        // spurious wake or a wake whose task another thread took does.
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            let unparker = {
                let state = context.shared.blocking.state();
                if state.threads == 0 {
                    break;
                }

                state.idle.first().cloned()
            };

            if let Some(unparker) = unparker {
                unparker.unpark();
            }

            context.sleep(Duration::from_millis(5)).await;
        }

        let state = context.shared.blocking.state();
        assert_eq!(state.threads, 0, "the thread outlived its keep-alive");
        assert!(last_busy.elapsed() >= keep_alive);
    });
}

#[test]
fn test_runner_stops_idle_blocking_threads_at_shutdown() {
    // An idle thread that closure did not wake would hold up shutdown until its
    // keep-alive passed.
    let cfg = config().with_blocking_keep_alive(NZDuration!(Duration::from_secs(60)));
    let start = Instant::now();
    let (registry, shared) = Runner::new(cfg).start(|context| async move {
        let handles: Vec<_> = (0..4)
            .map(|_| context.child("blocking").shared(true).spawn(|_| async {}))
            .collect();

        for handle in handles {
            handle.await.unwrap();
        }

        until_blocking_idle(&context).await;
        assert!(context.shared.blocking.state().threads > 0);
        (
            context.shared.blocking.clone(),
            Arc::downgrade(&context.shared),
        )
    });

    // Every blocking thread released its services before the runner returned.
    assert!(start.elapsed() < Duration::from_secs(30));
    let state = registry.state();
    assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
    assert!(state.idle.is_empty() && state.queue.is_empty());
    assert!(shared.upgrade().is_none());
}

#[test]
fn test_runner_waits_for_blocking_threads_to_exit() {
    let (paused, pausing) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let (metadata, received) = mpsc::channel();
    let runner = thread::spawn(move || {
        Runner::new(config()).start(|context| async move {
            context
                .child("blocking")
                .shared(true)
                .spawn(|_| async {})
                .await
                .unwrap();

            until_blocking_idle(&context).await;

            // Hold the idle thread once closure wakes it to exit.
            let fault = inject_worker_fault(
                FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
                WorkerFault::BeforeBlockingExit(Box::new(move || {
                    paused.send(()).unwrap();
                    let _ = released.recv_timeout(TEST_TIMEOUT);
                })),
            );

            metadata.send(context.shared.blocking.clone()).unwrap();
            fault
        })
    });

    // The held thread has not exited, so the runner cannot return, although
    // every task has finished.
    let registry = received.recv_timeout(TEST_TIMEOUT).unwrap();
    pausing.recv_timeout(TEST_TIMEOUT).unwrap();
    thread::sleep(Duration::from_millis(50));
    assert!(!runner.is_finished());
    {
        let state = registry.state();
        assert_eq!((state.reservations, state.slots, state.threads), (0, 0, 1));
    }

    release.send(()).unwrap();
    drop(runner.join().unwrap());
    assert_eq!(registry.state().threads, 0);
}

#[test]
fn test_failed_blocking_worker_hands_queued_tasks_to_a_new_worker() {
    /// A waker whose destruction, once released, fails the worker that runs it
    /// with a payload whose own destruction panics.
    struct FailingDrop {
        /// Report the failing thread once destruction begins.
        entered: Mutex<Option<oneshot::Sender<ThreadId>>>,
        /// Keep destruction going until the test releases it.
        release: Mutex<mpsc::Receiver<()>>,
        /// Destructions of the failure's payloads.
        drops: Arc<AtomicUsize>,
    }

    // The destructor performs the callback, which Waker::noop cannot model.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for FailingDrop {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for FailingDrop {
        fn drop(&mut self) {
            let entered = self.entered.get_mut().take().unwrap();
            entered.send(thread::current().id()).unwrap();
            let _ = self.release.get_mut().recv_timeout(TEST_TIMEOUT);
            panic_any(PanicPayload {
                drops: self.drops.clone(),
                panics: true,
            });
        }
    }

    let cfg = config()
        .with_max_blocking_threads(NZU32!(1))
        .with_catch_panics(true);

    Runner::new(cfg).start(|context| async move {
        let (entered, entering) = oneshot::channel();
        let (release, released) = mpsc::channel();
        let drops = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(FailingDrop {
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(released),
            drops: drops.clone(),
        }));

        // The worker runs the deferred drop while it retires the task, with the
        // only slot held.
        let failed = context
            .child("failed")
            .shared(true)
            .spawn(move |_| async move {
                Local::current().unwrap().borrow_mut().defer_drop(waker);
            });

        let thread = entering.await.unwrap();
        let queued = context
            .child("queued")
            .shared(true)
            .spawn(|_| async { thread::current().id() });

        assert_eq!(context.shared.blocking.state().queue.len(), 1);
        release.send(()).unwrap();
        failed.await.unwrap();

        // Reporting the failure destroys its payload, which panics again. The
        // thread survives both and runs the queued task on a new worker.
        select! {
            ran = queued => assert_eq!(ran.unwrap(), thread),
            _ = context.sleep(TEST_TIMEOUT) => panic!("the queued blocking task was stranded"),
        }

        assert_eq!(drops.load(Ordering::SeqCst), 2);
    });
}

/// A blocking worker callback failure with task panics uncaught still fails the
/// runner even after the blocking task's own handle succeeded.
#[test]
fn test_uncaught_blocking_worker_callback_failure_fails_the_runner() {
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config().with_catch_panics(false)).start(|context| async move {
            context
                .child("blocking")
                .shared(true)
                .spawn(|_| async {
                    Local::current()
                        .unwrap()
                        .borrow_mut()
                        .defer_drop(waker(Arc::new(PanicOnDrop)));
                })
                .await
                .unwrap();

            // Wait for the blocking worker to report its failure before the
            // root returns.
            until_blocking(&context, |state| state.reservations == 0).await;
            42
        })
    }));

    let panic = result.expect_err("an uncaught blocking worker failure must fail the runner");
    assert!(
        extract_panic_message(&*panic).contains("injected pool worker failure during shutdown")
    );
}

/// A blocking thread keeps serving sleeps and I/O on the same OS thread after a
/// caught task panic, which its worker survives, and after a worker callback
/// failure, which replaces its worker.
#[test]
fn test_failed_blocking_worker_is_replaced_on_its_thread() {
    Runner::new(config().with_catch_panics(true)).start(|context| async move {
        // Each task's worker serves its sleeps and I/O.
        let blocking = |label: &'static str| {
            context
                .child(label)
                .shared(true)
                .spawn(|context| async move {
                    context.sleep(Duration::from_millis(1)).await;
                    let (socket, mut peer) = UnixStream::pair().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    peer.write_all(b"x").unwrap();
                    register_recv(Arc::new(socket.into())).await.unwrap();
                    thread::current().id()
                })
        };

        let first = blocking("first").await.unwrap();
        until_blocking_idle(&context).await;

        // A task panic ends the task, and the thread runs the next one.
        let panicked = context
            .child("panicked")
            .shared(true)
            .spawn(|_| async { panic!("blocking task panicked") });

        assert!(matches!(panicked.await, Err(Error::Exited)));
        until_blocking_idle(&context).await;
        assert_eq!(blocking("after_panic").await.unwrap(), first);
        until_blocking_idle(&context).await;

        // A failed callback fails the task's worker, and the thread runs the
        // next task on a new one.
        let failed = context.child("failed").shared(true).spawn(|_| async {
            Local::current()
                .unwrap()
                .borrow_mut()
                .defer_drop(waker(Arc::new(PanicOnDrop)));
        });

        failed.await.unwrap();
        until_blocking_idle(&context).await;
        assert_eq!(blocking("after_failure").await.unwrap(), first);
        let state = context.shared.blocking.state();
        assert_eq!((state.slots, state.threads), (1, 1));
    });
}

#[test]
fn test_blocking_threads_reuse_the_lowest_free_number() {
    let cfg = config()
        .with_min_blocking_threads(1)
        .with_blocking_keep_alive(NZDuration!(Duration::from_millis(10)));

    Runner::new(cfg).start(|context| async move {
        // Tasks that run at once, each on a thread of its own, report their
        // threads' names.
        let spawner = &context;
        let names = |tasks| async move {
            let barrier = Arc::new(Barrier::new(tasks));
            let handles: Vec<_> = (0..tasks)
                .map(|_| {
                    let barrier = barrier.clone();
                    spawner
                        .child("blocking")
                        .shared(true)
                        .spawn(move |_| async move {
                            barrier.wait();
                            thread_name().unwrap()
                        })
                })
                .collect();

            let mut names = HashSet::new();
            for handle in handles {
                names.insert(handle.await.unwrap());
            }
            names
        };

        let name = |number: usize| format!("iou-block-{number}");

        // The minimum took the first number, and two more threads the next.
        assert_eq!(names(3).await, (0..3).map(name).collect());

        // Two threads exit after their keep-alive, and the one left waits idle.
        until_blocking(&context, |state| {
            state.reservations == 0 && state.threads == 1 && state.idle.len() == 1
        })
        .await;

        let left = {
            let state = context.shared.blocking.state();
            state.numbers.iter().position(|taken| taken).unwrap()
        };

        // Two tasks take the idle thread and start one, which takes the lowest
        // free number.
        let lowest = if left == 0 { 1 } else { 0 };
        assert_eq!(names(2).await, HashSet::from([name(left), name(lowest)]));
    });
}

#[test]
fn test_minimum_blocking_threads_start_with_the_runner_and_stay_idle() {
    let cfg = config()
        .with_min_blocking_threads(2)
        .with_blocking_keep_alive(NZDuration!(Duration::from_millis(10)));

    let (registry, shared) = Runner::new(cfg).start(|context| async move {
        // The runner started the minimum before its root, and it waits idle
        // before any blocking task is spawned.
        assert_eq!(context.shared.blocking.state().slots, 2);
        until_blocking(&context, |state| state.idle.len() == 2).await;

        // Four tasks that run at once take the two idle threads and start two
        // more.
        let barrier = Arc::new(Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let barrier = barrier.clone();
                context
                    .child("blocking")
                    .shared(true)
                    .spawn(move |_| async move {
                        barrier.wait();
                        thread::current().id()
                    })
            })
            .collect();

        let mut threads = HashSet::new();
        for handle in handles {
            threads.insert(handle.await.unwrap());
        }

        assert_eq!(threads.len(), 4);

        // Two threads exit after their keep-alive, and the other two stay idle
        // for many more.
        until_blocking(&context, |state| {
            state.reservations == 0 && state.threads == 2
        })
        .await;
        context.sleep(Duration::from_millis(100)).await;
        {
            let state = context.shared.blocking.state();
            assert_eq!((state.slots, state.threads, state.idle.len()), (2, 2, 2));
        }

        (
            context.shared.blocking.clone(),
            Arc::downgrade(&context.shared),
        )
    });

    // Shutdown stopped the idle minimum, which released the runner's services.
    let state = registry.state();
    assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
    assert!(state.idle.is_empty());
    assert!(shared.upgrade().is_none());
}

/// The configured minimum blocking threads are already created and listed idle
/// before the root factory runs, so a synchronous spawn in the factory takes
/// one immediately.
#[test]
fn test_minimum_blocking_threads_take_tasks_spawned_by_the_root_factory() {
    let cfg = config().with_min_blocking_threads(1);
    Runner::new(cfg).start(|context| {
        {
            let state = context.shared.blocking.state();
            assert_eq!((state.slots, state.threads, state.idle.len()), (1, 1, 1));
        }

        // The minimum is listed idle before the root factory runs, so a task it
        // spawns at once goes to the minimum's thread, even before that thread
        // gets to wait.
        let handle = context
            .child("blocking")
            .shared(true)
            .spawn(|_| async { thread_name().unwrap() });

        async move {
            assert_eq!(handle.await.unwrap(), "iou-block-0");
            let state = context.shared.blocking.state();
            assert_eq!((state.slots, state.threads), (1, 1));
        }
    });
}

#[test]
fn test_minimum_blocking_thread_creation_failure_fails_the_runner() {
    // Record the thread's unwind state when the unbuilt root is destroyed, and
    // fail that destruction unless it unwinds.
    struct FailingObserver(Arc<Mutex<Option<bool>>>);

    impl Drop for FailingObserver {
        fn drop(&mut self) {
            let panicking = thread::panicking();
            *self.0.lock() = Some(panicking);
            if !panicking {
                panic!("root builder destructor failed");
            }
        }
    }

    let called = Cell::new(false);
    let state = Arc::new(Mutex::new(None));
    let observer = FailingObserver(state.clone());

    // The second of three minimum blocking threads fails to be created.
    BLOCKING_FAIL_AFTER.set(Some(1));
    let result = catch_unwind(AssertUnwindSafe(|| {
        let called = &called;
        Runner::new(config().with_min_blocking_threads(3)).start(move |_| {
            drop(observer);
            called.set(true);
            async {}
        });
    }));

    // The failure fails the runner without building its root, which was
    // destroyed outside any unwind.
    let panic = result.expect_err("minimum blocking thread creation failure must fail the runner");
    assert!(extract_panic_message(&*panic).contains("injected worker launch failure"));
    assert!(!called.get());
    assert_eq!(*state.lock(), Some(false));

    // Shutdown stopped the thread that started and freed every number.
    let registry = BLOCKING_KEPT.take().expect("a blocking pool must be kept");
    let state = registry.state();
    assert_eq!((state.slots, state.threads, state.reservations), (0, 0, 0));
    assert!(state.idle.is_empty());
    assert!(state.numbers.iter().all(|taken| !taken));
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

            // Task completion can precede worker cleanup. Wait for registrations
            // to retire before inspecting notifications.
            poll_fn(|cx| {
                if context.shared.dedicated.state().live == 0 {
                    Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;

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
fn test_creation_failure_destroys_payload_before_releasing_tracking() {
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
fn test_launch_failure_destroys_reentrant_payload_after_unlocking_registry() {
    /// Retry worker creation from a rejected capture's destructor.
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

/// A blocking spawn whose thread cannot be created panics in its caller even
/// while another blocking thread runs, rather than queue its task behind a
/// task that may never end.
#[test]
fn test_blocking_thread_creation_failure_panics_beside_a_running_thread() {
    Runner::new(config()).start(|context| async move {
        // One blocking thread runs a task.
        let (entered, entering) = oneshot::channel();
        let (release, released) = mpsc::channel::<()>();
        let running = context
            .child("running")
            .shared(true)
            .spawn(move |_| async move {
                entered.send(()).unwrap();
                released.recv_timeout(TEST_TIMEOUT).unwrap();
            });

        entering.await.unwrap();

        let _fault = inject_worker_fault(
            FaultKey::Blocking(Arc::downgrade(&context.shared.blocking)),
            WorkerFault::Launch,
        );
        let result = catch_unwind(AssertUnwindSafe(|| {
            drop(context.child("failed").shared(true).spawn(|_| async {}));
        }));

        let panic = result.expect_err("thread creation failure must panic in its caller");
        assert!(extract_panic_message(&*panic).contains("failed to spawn thread"));

        // The failed spawn left nothing queued, and the running thread keeps
        // its slot.
        {
            let state = context.shared.blocking.state();
            assert_eq!((state.reservations, state.queue.len()), (1, 0));
            assert_eq!((state.slots, state.threads), (1, 1));
        }

        release.send(()).unwrap();
        running.await.unwrap();
    });
}

#[test]
fn test_creation_failure_in_caught_task_leaves_runner_usable() {
    for dedicated in [false, true] {
        Runner::new(config().with_catch_panics(true)).start(|context| async move {
            let caller = context.child("launch_caller");
            let caller = if dedicated {
                caller.dedicated()
            } else {
                caller
            };
            let result = caller
                .spawn(|context| async move {
                    let _fault = inject_worker_fault(
                        FaultKey::Dedicated(Arc::downgrade(&context.shared.dedicated)),
                        WorkerFault::Launch,
                    );
                    context
                        .child("failed_launch")
                        .dedicated()
                        .spawn(|_| async {})
                        .await
                        .unwrap();
                })
                .await;

            assert!(matches!(result, Err(Error::Exited)));
            assert_eq!(
                context
                    .child("survivor")
                    .spawn(|_| async { 7 })
                    .await
                    .unwrap(),
                7
            );
        });
    }
}

#[test]
fn test_worker_startup_failure_uses_configured_panic_policy() {
    for catch in [false, true] {
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_catch_panics(catch)).start(|context| async move {
                let _fault = inject_worker_fault(
                    FaultKey::Shared(Arc::downgrade(&context.shared)),
                    WorkerFault::Startup,
                );
                let failed = context
                    .child("failed_worker")
                    .dedicated()
                    .spawn(|_| async {});

                assert!(matches!(failed.await, Err(Error::Closed)));
                if !catch {
                    // Keep the root active until it observes the failure.
                    pending::<()>().await;
                }

                context
                    .child("sibling")
                    .spawn(|_| async { 11 })
                    .await
                    .unwrap()
            })
        }));

        if catch {
            assert_eq!(result.unwrap(), 11);
        } else {
            let panic = result.expect_err("an uncaught worker failure must interrupt the root");
            assert!(
                extract_panic_message(&*panic)
                    .contains("injected native worker initialization failure")
            );
        }
    }
}

#[test]
fn test_startup_failure_survives_rejected_payload_destructor_panic() {
    let drops = Arc::new(AtomicUsize::new(0));
    let observed = drops.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config().with_catch_panics(false)).start(|context| async move {
            let payload = RejectedPayload {
                owner: ReservationOwner::Dedicated(context.shared.dedicated.clone()),
                drops,
                panic_on_drop: true,
            };
            let _fault = inject_worker_fault(
                FaultKey::Shared(Arc::downgrade(&context.shared)),
                WorkerFault::Startup,
            );
            drop(
                context
                    .child("failed_launch")
                    .dedicated()
                    .spawn(move |_| payload),
            );
            pending::<()>().await;
        });
    }));

    let panic = result.expect_err("native startup failure must fail the runner");
    assert!(
        extract_panic_message(&*panic).contains("injected native worker initialization failure")
    );
    assert_eq!(observed.load(Ordering::SeqCst), 1);
}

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

#[test]
fn test_cancelled_task_disposal_is_contained() {
    for catch in [false, true] {
        for execution in [
            Execution::default(),
            Execution::Dedicated,
            Execution::Shared(true),
        ] {
            let drops = Arc::new(AtomicUsize::new(0));
            let task_drops = drops.clone();

            Runner::new(Config::default().with_catch_panics(catch)).start(|context| async move {
                let child = context.child("cancelled");
                let child = match execution {
                    Execution::Dedicated => child.dedicated(),
                    Execution::Shared(blocking) => child.shared(blocking),
                };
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

                context.child("survivor").spawn(|_| async {}).await.unwrap();
            });

            assert_eq!(drops.load(Ordering::Relaxed), 1);
        }
    }
}

#[test]
fn test_unpolled_task_disposal_is_contained() {
    for catch in [false, true] {
        let drops = Arc::new(AtomicUsize::new(0));
        let guard = PanickingDrop(drops.clone());
        let polled = Arc::new(AtomicBool::new(false));
        let task_polled = polled.clone();

        Runner::new(Config::default().with_catch_panics(catch)).start(|context| async move {
            // The root returns without yielding, leaving the guard captured
            // in an accepted task that shutdown must destroy without polling.
            context.child("unpolled").spawn(|_| async move {
                let _guard = guard;
                task_polled.store(true, Ordering::Relaxed);
                pending::<()>().await;
            });
        });

        assert!(!polled.load(Ordering::Relaxed));
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn test_self_woken_task_requeues_behind_queued_work() {
    // A task that wakes itself during its poll runs again only after the work
    // already queued, and completed tasks leave the task set.
    let order = Runner::new(config()).start(|context| async move {
        let order = Arc::new(Mutex::new(Vec::new()));
        let first = context.child("first").spawn({
            let order = order.clone();
            move |_| async move {
                order.lock().push("first");
                reschedule().await;
                order.lock().push("first again");
            }
        });
        let second = context.child("second").spawn({
            let order = order.clone();
            move |_| async move { order.lock().push("second") }
        });
        first.await.unwrap();
        second.await.unwrap();

        // Only the runner's service task is still registered.
        assert_eq!(context.shared.tasks.live(), 1);
        order.lock().clone()
    });
    assert_eq!(order, ["first", "second", "first again"]);
}

#[test]
fn test_shutdown_cancels_tasks_before_destruction() {
    /// Inspect supervision and metrics when the user future is destroyed.
    struct Cleanup {
        /// Total future destructions, including those before a first poll.
        drops: Arc<AtomicUsize>,
        /// Destructions that observed closed supervision and zero running tasks.
        cancelled: Arc<AtomicUsize>,
        /// Running-task metric updated by the execution wrapper.
        gauge: raw::Gauge,
        /// Retained descendant used to probe whether the supervision tree is closed.
        descendant: Arc<Tree>,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            // Record ordering without panicking inside the task disposal boundary.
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
                // Hold worker zero between the pool's close and the abort, so a
                // worker that drained the set before the abort would be caught.
                if workers > 1 {
                    BEFORE_ABORT.with(|slot| {
                        *slot.borrow_mut() =
                            Some(Box::new(|| thread::sleep(Duration::from_millis(20))));
                    });
                }
                let drops = &drops;
                let cancelled = &cancelled;
                let gauge = &gauge;

                async move {
                    // Build both wrappers directly so a shared gauge can check that the whole
                    // subtree is cancelled before either future is destroyed.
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

/// Shutdown between a foreign registration and delivery of its first runnable
/// clears the task without polling it.
#[test]
fn test_shutdown_between_registration_and_first_runnable_clears_the_task() {
    let drops = Arc::new(AtomicUsize::new(0));
    let polled = Arc::new(AtomicBool::new(false));
    let payload = DropCount(drops.clone());
    let future_polled = polled.clone();
    let (release, released) = mpsc::channel::<()>();

    let publisher = Runner::new(config()).start(|context| async move {
        let (inserted, inserting) = oneshot::channel();
        let publisher = thread::spawn(move || {
            // Pause this thread's registration once the set holds the task,
            // before its first runnable reaches the pool.
            AFTER_INSERT.set(Some(Box::new(move || {
                inserted.send(()).unwrap();
                released.recv_timeout(TEST_TIMEOUT).unwrap();
            })));
            context.child("foreign").spawn(move |_| async move {
                let _payload = payload;
                future_polled.store(true, Ordering::Relaxed);
            })
        });

        // Shut down while the publisher holds the only runnable.
        inserting.await.unwrap();
        publisher
    });

    // Teardown drained the set and dropped the future without polling it.
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    assert!(!polled.load(Ordering::Relaxed));

    // The pool's global queue has closed, so delivery discards the runnable,
    // and the handle is already closed.
    release.send(()).unwrap();
    let handle = publisher.join().unwrap();
    assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    assert!(!polled.load(Ordering::Relaxed));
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

/// Teardown drops every idle or queued future, spawned locally or from
/// another thread, while the worker's timers are still registered.
#[test]
fn test_teardown_drops_every_future_before_closing_timers() {
    /// Record whether the worker still holds timers when a future is dropped.
    struct TimerCheck {
        /// Futures dropped.
        drops: Arc<AtomicUsize>,
        /// Futures dropped while the worker's timers were still open.
        early: Arc<AtomicUsize>,
    }

    impl Drop for TimerCheck {
        fn drop(&mut self) {
            // The future's own sleep drops after this guard, so its timer is
            // still registered unless teardown has already closed its timers.
            let local = Local::current().expect("future dropped off its worker");

            if !local.borrow().timers().shared().is_closed() {
                self.early.fetch_add(1, Ordering::Relaxed);
            }

            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    const TASKS: usize = 32;
    let drops = Arc::new(AtomicUsize::new(0));
    let early = Arc::new(AtomicUsize::new(0));
    let idle = Runner::new(config()).start(|context| {
        let (drops, early) = (drops.clone(), early.clone());
        async move {
            let mut started = Vec::new();
            let mut wakes = Vec::new();
            for index in 0..TASKS {
                let (ready, ready_receiver) = oneshot::channel();
                let (wake, woken) = oneshot::channel::<()>();
                let guard = TimerCheck {
                    drops: drops.clone(),
                    early: early.clone(),
                };
                let spawner = context.child("pending");
                let spawn = move || {
                    spawner.spawn(move |context| async move {
                        let mut sleep = Box::pin(context.sleep(Duration::from_secs(3600)));
                        assert!(futures::poll!(&mut sleep).is_pending());
                        let _guard = guard;
                        ready.send(()).unwrap();
                        let _ = woken.await;
                        sleep.await;
                    })
                };

                // Half the tasks are spawned from another thread.
                if index % 2 == 0 {
                    spawn();
                } else {
                    thread::spawn(spawn).join().unwrap();
                }
                started.push(ready_receiver);
                wakes.push(wake);
            }
            for ready in started {
                ready.await.unwrap();
            }

            // Wake half the tasks, whose runnables stay queued since the root
            // returns without yielding. The rest stay idle, since their senders
            // outlive the runner.
            let (woken, idle): (Vec<_>, Vec<_>) = wakes
                .into_iter()
                .enumerate()
                .partition(|(index, _)| index % 4 < 2);
            for (_, wake) in woken {
                wake.send(()).unwrap();
            }
            idle
        }
    });

    assert_eq!(drops.load(Ordering::Relaxed), TASKS);
    assert_eq!(early.load(Ordering::Relaxed), TASKS);
    drop(idle);
}

#[test]
fn test_shutdown_waits_for_dedicated_task_destruction() {
    /// Hold task disposal open until the test inspects the shutdown wait.
    struct HeldDestructor {
        /// Tell the test that destruction has begun.
        entered: mpsc::Sender<()>,
        /// Keep the worker active until the test permits destruction to finish.
        release: mpsc::Receiver<()>,
    }

    impl Drop for HeldDestructor {
        fn drop(&mut self) {
            let _ = self.entered.send(());
            let _ = self.release.recv_timeout(TEST_TIMEOUT);
        }
    }

    let (metadata, received) = mpsc::channel();
    let (entered, entering) = mpsc::channel();
    let (release, released) = mpsc::channel();

    let runner = thread::spawn(move || {
        Runner::new(config()).start(|context| async move {
            metadata.send(context.shared.dedicated.clone()).unwrap();
            let (started, starting) = oneshot::channel();
            context
                .child("cancelled_worker")
                .dedicated()
                .spawn(move |_| async move {
                    let _payload = HeldDestructor {
                        entered,
                        release: released,
                    };
                    started.send(()).unwrap();
                    pending::<()>().await;
                });
            starting.await.unwrap();
        });
    });

    // Destruction has started, but shutdown still owes this worker's
    // reservation.
    let gate = received.recv_timeout(TEST_TIMEOUT).unwrap();
    entering.recv_timeout(TEST_TIMEOUT).unwrap();
    assert!(gate.state().closed);
    assert_eq!(gate.state().live, 1);
    assert!(!runner.is_finished());

    release.send(()).unwrap();
    runner.join().unwrap();

    assert_eq!(gate.state().live, 0);
}

#[test]
fn test_shutdown_waits_for_workers_without_observing_late_panics() {
    /// Signal the end of root execution before allowing a worker failure to publish.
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

            let runner = thread::spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    Runner::new(config().with_catch_panics(false)).start(move |context| {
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
                            // Root destruction ends execution. Shutdown still waits
                            // for this publisher to release its worker responsibility.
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

            // The root is finished, but its runner must wait for the late publisher.
            let (owner, publisher) = received.recv_timeout(TEST_TIMEOUT).unwrap();
            publication.recv_timeout(TEST_TIMEOUT).unwrap();
            assert_eq!(owner.count(), 1);
            assert!(!runner.is_finished());

            // Publish after root execution ends. It must not replace the root result.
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

            assert_eq!(owner.count(), 0);
        }
    }
}

#[test]
fn test_worker_releases_storage_and_durable_io_before_tracking_ends() {
    let cfg = config();
    let directory = cfg.storage_directory().clone();
    let (released, after_release) = mpsc::channel();
    let (finish, finished) = mpsc::channel();

    let (shared, gate, _fault) = Runner::new(cfg).start(|context| async move {
        let shared = Arc::downgrade(&context.shared);
        let gate = context.shared.dedicated.clone();
        let fault = inject_worker_fault(
            FaultKey::Dedicated(Arc::downgrade(&gate)),
            WorkerFault::AfterRelease(Box::new(move || {
                // Keep the guard and thread-entry locals alive after count zero,
                // so their destruction cannot hide a retained Shared reference.
                let _ = released.send(());
                let _ = finished.recv_timeout(TEST_TIMEOUT);
            })),
        );
        context
            .child("durable_worker")
            .dedicated()
            .spawn(move |context| async move {
                let (blob, _) = context.open("partition", b"retained").await.unwrap();

                // Drop the write after registration so shutdown must finish its
                // durable I/O without an observer.
                let write = blob.write_at(0, b"durable", WriteOptions::SYNC);
                assert!(write.now_or_never().is_none());
                drop(blob);
            })
            .await
            .unwrap();
        (shared, gate, fault)
    });

    // Tracking reached zero while thread-entry locals are deliberately held alive.
    after_release.recv_timeout(TEST_TIMEOUT).unwrap();
    assert_eq!(gate.state().live, 0);
    assert!(shared.upgrade().is_none());

    // Runtime cleanup must already have released both the lock and durable I/O.
    let contender = File::options()
        .write(true)
        .open(directory.join(".hold"))
        .unwrap();
    contender
        .try_lock()
        .expect("runtime cleanup must release storage before tracking ends");
    let bytes = fs::read(
        directory
            .join("partition")
            .join(commonware_formatting::hex(b"retained")),
    )
    .unwrap();
    assert!(bytes.ends_with(b"durable"));

    finish.send(()).unwrap();
    drop(contender);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
// Retain the task handle to check its result after the runner closes the pool.
#[allow(clippy::async_yields_async)]
fn test_queued_foreign_task_disposal_is_contained_at_shutdown() {
    for catch in [false, true] {
        let drops = Arc::new(AtomicUsize::new(0));
        let payload = PanickingDrop(drops.clone());

        let handle = Runner::new(config().with_catch_panics(catch)).start(|context| async move {
            let remote = context.child("queued_foreign");

            // Joining only the publisher leaves its accepted task in the
            // global queue when this root completes its first poll.
            thread::spawn(move || {
                remote.spawn(move |_| async move {
                    let _payload = payload;
                    panic!("queued task must not be polled");
                })
            })
            .join()
            .unwrap()
        });

        assert!(matches!(block_on(handle), Err(Error::Closed)));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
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
fn test_contain_handles_panicking_payloads() {
    assert_eq!(Panics::contain(|| 7), Some(7));

    for panics in [false, true] {
        let drops = Arc::new(AtomicUsize::new(0));
        let payload = PanicPayload {
            drops: drops.clone(),
            panics,
        };

        assert!(Panics::contain(|| panic_any(payload)).is_none());

        // Dispose of the original payload, but leave a secondary panic's
        // payload untouched so destruction cannot start another failure.
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn test_callback_failure_does_not_skip_siblings() {
    /// Record a wake before optionally panicking so later callbacks remain observable.
    struct Callback {
        /// Total invocations across both wakers.
        calls: Arc<AtomicUsize>,
        /// Whether this callback fails after recording its invocation.
        panics: bool,
    }

    impl ArcWake for Callback {
        fn wake_by_ref(arc_self: &Arc<Self>) {
            arc_self.calls.fetch_add(1, Ordering::Relaxed);
            assert!(!arc_self.panics, "wake failed");
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let callbacks = [true, false].map(|panics| {
        waker(Arc::new(Callback {
            calls: calls.clone(),
            panics,
        }))
    });
    let mut deferred = Deferred {
        wakes: callbacks.into(),
        ..Deferred::default()
    };
    let mut panics = Panics::default();

    assert!(panics.take().is_none());

    // The first wake fails, but the rest of the batch must still run.
    deferred.run(&mut panics);

    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert!(deferred.is_empty());

    assert_eq!(
        panics.take().unwrap().downcast_ref::<&str>(),
        Some(&"wake failed")
    );
    assert!(panics.take().is_none());
}

#[test]
fn test_unreported_panic_payloads_are_not_destroyed() {
    /// Detect destruction of payloads that panic accumulation must leave untouched.
    struct Dangerous;

    impl Drop for Dangerous {
        fn drop(&mut self) {
            panic!("payload destructor must not run");
        }
    }

    let mut panics = Panics::default();
    panics.retain(Box::new("first"));
    panics.retain(Box::new(Dangerous));

    // A later failure must preserve the original payload without dropping its own.
    assert_eq!(
        panics.take().unwrap().downcast_ref::<&str>(),
        Some(&"first")
    );

    // Dropping the accumulator must also leave an unclaimed payload alone.
    panics.retain(Box::new(Dangerous));
    drop(panics);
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

            // A dedicated worker retains a sync that waits for the permit, then
            // cleans up with the first sleep's drop in its callback batch.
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
            // Awaiting done_rx keeps worker registration open during TLS destruction.
            // A panic escaping this TLS destructor would abort the process.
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

        // The first worker now blocks in native TLS, outside runtime tracking.
        // Another worker can start while the root releases the ordinary task.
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

/// Tasks spread across the workers and complete. With one worker every task
/// runs on the root's thread. With more, the first spawn stays on worker zero
/// and the others start elsewhere while the root holds it.
#[test]
fn test_tasks_spread_across_workers_and_complete() {
    for count in [1, 2, 4] {
        let borrowed = Rc::new(Cell::new(0));
        let state = &borrowed;
        let cfg = config().with_worker_threads(NZUsize!(count));
        assert_eq!(cfg.worker_threads().get(), count);
        Runner::new(cfg).start(|context| async move {
            let root = thread::current().id();
            let started = Arc::new(AtomicUsize::new(0));
            let mut tasks = Vec::new();
            for _ in 0..count * 3 {
                let started = started.clone();
                tasks.push(context.child("worker").spawn(move |_| async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    thread::current().id()
                }));
            }

            // Worker zero keeps the first spawn and queues the rest globally,
            // so when there are other workers they start those while the root
            // holds worker zero.
            if count > 1 {
                let deadline = Instant::now() + TEST_TIMEOUT;
                while started.load(Ordering::SeqCst) < count * 3 - 1 {
                    assert!(
                        Instant::now() < deadline,
                        "globally queued tasks must start"
                    );
                    std::hint::spin_loop();
                }
            }

            let mut ids = Vec::new();
            for task in tasks {
                ids.push(task.await.unwrap());
            }
            let distinct = ids.iter().collect::<HashSet<_>>();
            assert!(distinct.len() <= count);
            if count == 1 {
                assert!(ids.iter().all(|id| *id == root));
            } else {
                assert_eq!(ids[0], root, "a quiet worker must keep its spawn");
                assert!(ids[1..].iter().all(|id| *id != root));
            }
            state.set(1);
        });
        assert_eq!(borrowed.get(), 1);
        assert!(Local::current().is_none());
    }
}

/// A wake of an idle task queues it on the waker's worker, so a pair started on
/// two workers converges onto the first waker's worker and stays there. A lone
/// queued runnable is not stolen, so the idle worker takes neither end.
#[test]
fn test_chatty_pair_converges_onto_one_worker() {
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        let (request, mut requests) = commonware_utils::channel::mpsc::channel::<ThreadId>(1);
        let (response, mut responses) = commonware_utils::channel::mpsc::channel::<ThreadId>(1);

        // The responder starts on worker one. That worker parks only after the
        // responder's first poll returns, and the poll leaves the responder
        // idle. A wake that finds a task mid-poll leaves it on its poller.
        let idle = Arc::new(AtomicBool::new(false));
        let (responder, responder_first) = spawn_elsewhere(&context, {
            let pool = context.shared.pool.clone();
            let idle = idle.clone();
            async move {
                on_next_park(&pool, 1, ParkPoint::BeforeIdle, move || {
                    idle.store(true, Ordering::Release);
                });
                let mut seen = Vec::new();
                while let Some(requester) = requests.recv().await {
                    seen.push((requester, thread::current().id()));
                    response.send(thread::current().id()).await.unwrap();
                }
                seen
            }
        });
        let deadline = Instant::now() + TEST_TIMEOUT;
        while !idle.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "the responder must go idle");
            std::hint::spin_loop();
        }

        // The requester starts here. Its first request moves the responder
        // here, after which each task is woken only by the other on this
        // worker while idle.
        let requester = context.child("requester").spawn(move |_| async move {
            let mut seen = Vec::new();
            for _ in 0..200 {
                let sent_from = thread::current().id();
                request.send(sent_from).await.unwrap();
                let responder = responses.recv().await.unwrap();
                seen.push((sent_from, responder));
            }
            seen
        });

        let requester_seen = requester.await.unwrap();
        let responder_seen = responder.await.unwrap();
        let home = thread::current().id();
        assert_ne!(responder_first, home);
        assert!(
            requester_seen
                .iter()
                .chain(&responder_seen)
                .all(|(a, b)| *a == home && *b == home),
            "the pair must converge onto one worker"
        );
    });
}

/// Shutdown destroys every pending task on a worker thread, whether the root
/// returns or panics.
#[test]
fn test_shutdown_destroys_tasks_on_a_worker() {
    struct OwnedDrop(Arc<AtomicUsize>);
    impl Drop for OwnedDrop {
        fn drop(&mut self) {
            assert!(Local::current().is_some());
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    for panic_root in [false, true] {
        let dropped = Arc::new(AtomicUsize::new(0));
        let observed = dropped.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_worker_threads(NZUsize!(4))).start(|context| async move {
                let mut ready = Vec::new();
                for _ in 0..12 {
                    let (started, receiver) = oneshot::channel();
                    ready.push(receiver);
                    let dropped = dropped.clone();
                    context.child("pending").spawn(move |context| async move {
                        let _guard = OwnedDrop(dropped);
                        let sleep = context.sleep(Duration::from_secs(3600));
                        let mut sleep = pin!(sleep);
                        assert!(futures::poll!(&mut sleep).is_pending());
                        started.send(()).unwrap();
                        sleep.await;
                    });
                }
                for receiver in ready {
                    receiver.await.unwrap();
                }
                assert!(!panic_root, "root failure");
            });
        }));
        assert_eq!(result.is_err(), panic_root);
        assert_eq!(observed.load(Ordering::Relaxed), 12);
    }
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
        if io {
            BLOCKING_IO_FAIL.set(Some(launch));
        } else {
            POOL_FAIL_AT.set(Some((2, launch)));
        }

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

/// A task panic on another pool worker fails the runner unless task panics are
/// caught, and then only the task's handle sees it while the pool runs on.
/// Either way the pool frees every task cell and leaves a clean idle state.
#[test]
fn test_remote_task_panic_respects_policy() {
    for catch in [false, true] {
        let kept = KeptPool::default();
        let keeper = kept.clone();
        let cfg = config()
            .with_worker_threads(NZUsize!(2))
            .with_catch_panics(catch);
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(cfg).start(|context| async move {
                keeper.keep(&context);
                let (task, _) = spawn_elsewhere(&context, async {
                    panic!("remote ordinary task failed");
                });
                if catch {
                    assert!(matches!(task.await, Err(Error::Exited)));
                    let survivor = context.child("survivor").spawn(|_| async { 7 });
                    assert_eq!(survivor.await.unwrap(), 7);
                } else {
                    pending::<()>().await;
                }
            });
        }));
        assert_eq!(result.is_err(), !catch);
        kept.check();
    }
}

/// Shutdown completes the writes that tasks dropped while they were still
/// queued behind a one-slot ring, on the ring of each worker, so a second
/// runner reads back every byte.
#[test]
fn test_shutdown_drains_queued_writes_on_every_ring() {
    let cfg = config()
        .with_worker_threads(NZUsize!(2))
        .with_ring_size(NZU32!(1))
        .with_storage_queue_depth(NZU32!(1));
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

/// A task woken from a worker of another runtime runs on its own runtime's
/// workers, not on the waker's.
#[test]
fn test_wake_from_another_runtime_stays_in_its_own_pool() {
    // Runtime A owns the waiting task. Runtime B's worker performs the wake
    // from inside one of its own task polls, so the current thread has a
    // worker, but one of the wrong pool.
    let (to_b, from_a) = mpsc::channel::<oneshot::Sender<()>>();
    let (report, reports) = mpsc::channel::<(ThreadId, ThreadId)>();
    let (to_a, from_b) = mpsc::channel::<ThreadId>();
    let a = thread::spawn(move || {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let (wake, waiter) = oneshot::channel::<()>();
            let task = context.child("waiter").spawn(|_| async move {
                let before = thread::current().id();
                waiter.await.unwrap();
                (before, thread::current().id())
            });

            // The waiter starts on this worker and waits before the root
            // runs again, so runtime B's send has a waker to wake.
            reschedule().await;
            to_b.send(wake).unwrap();
            report.send(task.await.unwrap()).unwrap();
            to_a.send(thread::current().id()).unwrap();
        });
    });
    let cfg = config().with_worker_threads(NZUsize!(2));
    let sender = Runner::new(cfg).start(|context| async move {
        let wake = from_a.recv().unwrap();
        context
            .child("sender")
            .spawn(|_| async move {
                wake.send(()).unwrap();
                thread::current().id()
            })
            .await
            .unwrap()
    });
    let (before, after) = reports.recv().unwrap();
    let _ = from_b.recv().unwrap();
    a.join().unwrap();
    assert_ne!(
        after, sender,
        "the task must not poll on another runtime's worker"
    );
    assert_ne!(before, sender);
}

/// An ordinary task woken from a dedicated worker runs on a pool worker, not on
/// the dedicated thread, with one pool worker and with two. A dedicated worker
/// serves no task set.
#[test]
fn test_wake_from_a_dedicated_worker_goes_to_the_pool() {
    for workers in [1, 2] {
        Runner::new(config().with_worker_threads(NZUsize!(workers))).start(|context| async move {
            let (wake, waiter) = oneshot::channel::<()>();
            let task = context.child("waiter").spawn(|_| async move {
                let before = thread::current().id();
                waiter.await.unwrap();
                (before, thread::current().id())
            });
            reschedule().await;
            let sender = context
                .child("sender")
                .dedicated()
                .spawn(|_| async move {
                    wake.send(()).unwrap();
                    thread::current().id()
                })
                .await
                .unwrap();
            let (before, after) = task.await.unwrap();
            assert_ne!(before, sender);
            assert_ne!(
                after, sender,
                "an ordinary task must not poll on a dedicated worker"
            );
        });
    }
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

/// A wake on a pool worker queues the woken task on that worker, even while
/// another worker is parked and could take it from the global queue. A lone
/// queued runnable is not stolen, so it waits there for the waker's poll.
#[test]
fn test_wake_on_a_pool_worker_keeps_the_task_there() {
    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let (wake, woken) = oneshot::channel::<()>();
        let polled_on = Arc::new(Mutex::new(None));

        // The sleeper waits on worker zero until the wake.
        let sleeper = context.child("sleeper").spawn({
            let polled_on = polled_on.clone();
            move |_| async move {
                woken.await.unwrap();
                *polled_on.lock() = Some(thread::current().id());
            }
        });
        reschedule().await;

        // The waker runs on another worker, wakes the sleeper, and keeps its
        // worker busy while another worker stays parked.
        let (waker, waker_thread) = spawn_elsewhere(&context, async move {
            wake.send(()).unwrap();
            let until = Instant::now() + Duration::from_millis(100);
            while Instant::now() < until {
                std::hint::spin_loop();
            }
        });
        waker.await.unwrap();
        sleeper.await.unwrap();
        assert_eq!(*polled_on.lock(), Some(waker_thread));
    });
}

/// A push racing a worker's park reaches it in either wait. A push before the
/// worker publishes itself idle finds no idle bit, so the worker's look at the
/// global queue after publishing must find it. A push after the worker finds
/// the queue empty claims its idle bit and wakes it. Either way the worker
/// leaves the idle set.
#[test]
fn test_push_racing_a_park_reaches_the_worker() {
    for point in [ParkPoint::BeforeIdle, ParkPoint::BeforeWait] {
        for in_ring in [false, true] {
            Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
                let pool = context.shared.pool.clone();
                let (other, _peer) = occupy_worker_one(&context, in_ring);

                // Only worker one can start the target while the root holds
                // this worker.
                let started = Arc::new(Mutex::new(None));
                let idle = Arc::new(AtomicBool::new(true));
                on_next_park(&pool, 1, point, {
                    let context = context.child("target");
                    let started = started.clone();
                    let idle = idle.clone();
                    let pool = pool.clone();
                    move || {
                        thread::spawn(move || {
                            context.spawn(move |_| async move {
                                idle.store(pool.idle().is_idle(1), Ordering::SeqCst);
                                *started.lock() = Some(thread::current().id());
                            });
                        })
                        .join()
                        .unwrap();
                    }
                });

                // Waking worker one sends it through its loop to that park.
                let _ = spawn_elsewhere(&context, async {});
                assert_eq!(wait_started(&started), other);
                assert!(
                    !idle.load(Ordering::SeqCst),
                    "a busy worker must not stay in the idle set"
                );
            });
        }
    }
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

/// A worker whose run queue never runs dry still takes from the global queue
/// every configured interval.
///
/// With one task requeuing itself, a take moves a share of the global queue, so
/// a burst of foreign wakes waits about one interval in all rather than one
/// interval each. With enough requeuing tasks to keep the run queue at least
/// half full, each take moves one runnable, so the k-th wake of the burst waits
/// at most k + 1 intervals of the other tasks' polls.
#[test]
fn test_busy_worker_takes_a_share_of_the_global_queue_every_interval() {
    /// Idle tasks that the burst of foreign wakes resumes.
    const WAITERS: usize = 64;

    // The tasks requeuing themselves, the most polls they make before the
    // burst has run, and whether each take moves only one runnable.
    for (requeuers, most_polls, one_per_take) in [(1, 100_000, false), (200, 10_000_000, true)] {
        for interval in [config().global_queue_interval().get(), 4] {
            let cfg = config().with_global_queue_interval(NZU32!(interval));
            Runner::new(cfg).start(|context| async move {
                // Idle tasks waiting for a wake from outside the pool, polled
                // to pending before the requeuing tasks start.
                let polls = Arc::new(AtomicUsize::new(0));
                let lags = Arc::new(Mutex::new(Vec::new()));
                let mut senders = Vec::new();
                let mut waiters = Vec::new();
                for _ in 0..WAITERS {
                    let (sender, receiver) = oneshot::channel::<usize>();
                    senders.push(sender);
                    let lags = lags.clone();
                    let polls = polls.clone();
                    waiters.push(context.child("waiter").spawn(move |_| async move {
                        let before = receiver.await.unwrap();
                        lags.lock().push(polls.load(Ordering::Relaxed) - before);
                    }));
                }
                reschedule().await;

                // Every poll of a requeuing task counts.
                let stop = Arc::new(AtomicBool::new(false));
                let mut tasks = Vec::new();
                for _ in 0..requeuers {
                    let stop = stop.clone();
                    let polls = polls.clone();
                    tasks.push(context.child("requeuer").spawn(move |_| async move {
                        while !stop.load(Ordering::Relaxed) {
                            let count = polls.fetch_add(1, Ordering::Relaxed);
                            assert!(count < most_polls, "the global queue must not starve");
                            reschedule().await;
                        }
                    }));
                }
                reschedule().await;

                let before = polls.load(Ordering::Relaxed);
                thread::spawn(move || {
                    for sender in senders {
                        sender.send(before).unwrap();
                    }
                })
                .join()
                .unwrap();
                for waiter in waiters {
                    waiter.await.unwrap();
                }
                stop.store(true, Ordering::Relaxed);
                for task in tasks {
                    task.await.unwrap();
                }

                let mut lags = lags.lock().clone();
                assert_eq!(lags.len(), WAITERS);
                lags.sort_unstable();
                let interval = interval as usize;
                for (index, lag) in lags.iter().enumerate() {
                    let bound = if one_per_take {
                        (index + 2) * interval
                    } else {
                        2 * interval
                    };
                    assert!(
                        *lag <= bound,
                        "foreign wake {index} must wait at most {bound} polls but waited {lag} \
                         with interval {interval} and {requeuers} requeuing tasks"
                    );
                }
            });
        }
    }
}

/// A busy worker takes from the global queue on exactly every configured
/// interval. A task queued there just after one take runs after the interval's
/// other polls, none of them at 1.
#[test]
fn test_busy_worker_checks_the_global_queue_every_interval() {
    /// Tasks in the chain of foreign spawns.
    const CHAIN: usize = 8;
    for interval in [1, 2, 4, config().global_queue_interval().get()] {
        let cfg = config().with_global_queue_interval(NZU32!(interval));
        Runner::new(cfg).start(|context| async move {
            // A task that requeues itself keeps this worker's run queue busy.
            let polls = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let yielder = context.child("yielder").spawn({
                let polls = polls.clone();
                let stop = stop.clone();
                move |_| async move {
                    while !stop.load(Ordering::Relaxed) {
                        polls.fetch_add(1, Ordering::Relaxed);
                        reschedule().await;
                    }
                }
            });

            let (done, records) = oneshot::channel();
            chain_foreign_spawns(context.child("chain"), polls, Vec::new(), CHAIN, done);
            let records = records.await.unwrap();
            stop.store(true, Ordering::Relaxed);
            yielder.await.unwrap();

            // The first task waits for wherever the countdown stood. Each later
            // one is queued while its predecessor polls, so it waits exactly
            // one interval. The runner's metrics task sleeps for ten seconds
            // after its first poll, so it takes none of those polls.
            assert_eq!(records.len(), CHAIN);
            for pair in records.windows(2) {
                assert_eq!(
                    pair[1] - pair[0],
                    interval as usize - 1,
                    "interval {interval}"
                );
            }
        });
    }
}

/// A storm of sleeps due at once beside a task whose every poll outlasts the
/// backlog slice. Each expiry pass fires one budget, about one group's worth,
/// and each group completes its other sleeps early once woken. With a full
/// batch between passes, every group after the first would wait for about
/// [`BATCH_SIZE`] of the long polls. The slice holds the whole storm to a few.
/// Once the storm has drained, a pass that reaches every due deadline clears
/// the backlog, possibly after a few more sliced passes while a stale bucket
/// bound stays early, and the long polls get full batches again.
#[test]
fn test_expiry_backlog_keeps_pace_with_long_polls() {
    /// Groups of sleeps, each owned by one task.
    const GROUPS: usize = 4;

    /// Time from the storm's setup to its deadline, by which every group must
    /// have registered, with ample room for a slow host.
    const LEAD: Duration = Duration::from_millis(200);

    /// Long polls measured after the storm, enough to span a full batch after
    /// several batches cut short while the backlog lingers.
    const MEASURED: usize = 4 * BATCH_SIZE;

    Runner::new(config()).start(|context| async move {
        // A task that requeues itself after polling for twice the slice. Once
        // the storm has drained, it measures the longest run of its polls that
        // share one service time, so no pass came between them.
        let polls = Arc::new(AtomicUsize::new(0));
        let drained = Arc::new(AtomicBool::new(false));
        let spinner = context.child("spinner").spawn({
            let polls = polls.clone();
            let drained = drained.clone();
            move |_| async move {
                let (mut turn, mut run, mut longest, mut measured) = (None, 0, 0, 0);

                while measured < MEASURED {
                    let began = Instant::now();

                    while began.elapsed() < 2 * BACKLOG_SLICE {
                        std::hint::spin_loop();
                    }

                    polls.fetch_add(1, Ordering::Relaxed);

                    if drained.load(Ordering::Relaxed) {
                        let current = timers::tests::turn();
                        run = if current == turn { run + 1 } else { 1 };
                        turn = current;
                        longest = longest.max(run);
                        measured += 1;
                    }

                    reschedule().await;
                }

                longest
            }
        });

        // Each group registers two budgets of sleeps in one poll on the only
        // worker, all at one deadline, then awaits them in order.
        let deadline = SystemTime::now() + LEAD;
        let groups: Vec<_> = (0..GROUPS)
            .map(|_| {
                let polls = polls.clone();
                context.child("group").spawn(move |context| async move {
                    // Register every sleep in one poll.
                    let mut sleeps: Vec<_> = (0..2 * BUDGET)
                        .map(|_| context.sleep_until(deadline))
                        .collect();

                    poll_fn(|cx| {
                        for sleep in &mut sleeps {
                            assert!(
                                sleep.poll_unpin(cx).is_pending(),
                                "the storm's deadline passed before its group registered"
                            );
                        }

                        Poll::Ready(())
                    })
                    .await;

                    // Report the long polls counted when the first sleep
                    // completed and when the last one did.
                    let mut first = None;

                    for sleep in sleeps {
                        sleep.await;
                        first.get_or_insert(polls.load(Ordering::Relaxed));
                    }

                    (first.unwrap(), polls.load(Ordering::Relaxed))
                })
            })
            .collect();

        // The storm spans from the earliest first completion to the latest
        // last one. Once it has drained, the spinner measures.
        let (mut first, mut last) = (usize::MAX, 0);

        for group in groups {
            let (began, ended) = group.await.unwrap();
            first = first.min(began);
            last = last.max(ended);
        }

        drained.store(true, Ordering::Relaxed);
        let longest = spinner.await.unwrap();

        // Every pass after the first followed a slice, not a full batch.
        assert!(
            last - first < BATCH_SIZE,
            "the storm spanned {} long polls",
            last - first
        );

        // A pass soon after the storm cleared the backlog, so a full batch of
        // long polls, and no more, ran between two later passes.
        assert_eq!(
            longest, BATCH_SIZE,
            "longest run of long polls between passes in {MEASURED} after the storm"
        );
    });
}

/// A storm of request deadlines due at once beside a task whose every poll
/// outlasts the backlog slice. Each expiry pass times out one budget of
/// requests. With a full batch between passes, each further budget would wait
/// for about [`BATCH_SIZE`] of the long polls. The slice holds the whole storm to
/// a few. Queued requests time out without the kernel. In-flight ones retire
/// through their cancelled operations' CQEs, which a busy turn reaps up to a
/// budget of.
#[test]
fn test_deadline_backlog_keeps_pace_with_long_polls() {
    /// Requests in the storm, three budgets.
    const REQUESTS: usize = 3 * BUDGET as usize;

    /// Time from the storm's setup to its deadline, by which every request
    /// must have registered, with ample room for a slow host.
    const LEAD: Duration = Duration::from_millis(200);

    /// Receives without a deadline registered ahead of the storm. A pass
    /// stages at most [`MAX_FLUSHES`] requests through the one-entry SQ.
    const FILLERS: usize = 4 * BUDGET as usize;

    /// Most passes before the deadline: one per full batch of long polls,
    /// and one more at each end.
    const PASSES: usize =
        LEAD.as_micros() as usize / (BATCH_SIZE * 2 * BACKLOG_SLICE.as_micros() as usize) + 2;

    // Those passes stage at most half of the fillers.
    const _: () = assert!(2 * PASSES * MAX_FLUSHES <= FILLERS);

    // Run the storm with its requests `queued` behind a one-entry SQ, or in
    // flight on a ring of `size`.
    let storm = |queued: bool, size: u32| {
        // With `queued`, the fillers keep the storm's requests queued behind the
        // one-entry SQ, so they time out without the kernel. Otherwise every
        // request reaches the kernel, and each timeout needs a cancellation.
        let (cfg, fillers) = if queued {
            (config().with_ring_size(NZU32!(1)), FILLERS)
        } else {
            (config().with_ring_size(NZU32!(size)), 0)
        };

        Runner::new(cfg).start(move |context| async move {
            // A task that requeues itself after polling for twice the slice.
            let polls = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let spinner = context.child("spinner").spawn({
                let polls = polls.clone();
                let stop = stop.clone();
                move |_| async move {
                    while !stop.load(Ordering::Relaxed) {
                        let began = Instant::now();

                        while began.elapsed() < 2 * BACKLOG_SLICE {
                            std::hint::spin_loop();
                        }

                        polls.fetch_add(1, Ordering::Relaxed);
                        reschedule().await;
                    }
                }
            });

            // Receives on a socket that never has data, registered in one poll
            // on the only worker, all but the fillers at one deadline.
            let (socket, _peer) = UnixStream::pair().unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let receive = move |deadline| {
                Operation::register(Request::Recv(RecvRequest {
                    fd: fd.clone(),
                    buf: IoBufMut::zeroed(1),
                    offset: 0,
                    len: 1,
                    exact: true,
                    deadline,
                }))
            };

            let storm = context.child("storm").spawn({
                let polls = polls.clone();
                move |_| async move {
                    let _fillers: Vec<_> = (0..fillers).map(|_| receive(None)).collect();
                    let deadline = Instant::now() + LEAD;
                    let requests: Vec<_> = (0..REQUESTS).map(|_| receive(Some(deadline))).collect();

                    // Without fillers, every request reaches the kernel before the
                    // deadline, so each timeout needs a cancellation.
                    if !queued {
                        let in_flight = || {
                            let local = Local::current().unwrap();
                            let local = local.borrow();
                            in_flight(local.driver())
                        };
                        while in_flight() < REQUESTS {
                            assert!(Instant::now() < deadline, "the storm missed its deadline");
                            reschedule().await;
                        }
                    }

                    // Report the long polls counted when the first request timed
                    // out and when the last one did.
                    let mut first = None;

                    for request in requests {
                        assert!(matches!(
                            request.await,
                            Ok(RequestOutput::Recv(Err((_, Error::Timeout))))
                        ));
                        first.get_or_insert(polls.load(Ordering::Relaxed));
                    }

                    (first.unwrap(), polls.load(Ordering::Relaxed))
                }
            });

            let (first, last) = storm.await.unwrap();
            stop.store(true, Ordering::Relaxed);
            spinner.await.unwrap();

            // Every pass after the first followed a slice, not a full batch.
            assert!(
                last - first < BATCH_SIZE,
                "the storm (queued: {queued}) spanned {} long polls",
                last - first
            );
        });
    };

    storm(true, 1);
    for size in [8, 16, 128] {
        storm(false, size);
    }
}

/// A deadline storm of in-flight receives, as in
/// [`test_deadline_backlog_keeps_pace_with_long_polls`], whose cancelled
/// completions share the kernel's task work with unrelated ready receives.
/// After the last deadline expires and every cancellation is submitted, the
/// turn that stops at its budget leaves completions in the kernel. The next
/// pass must still follow a slice, not a full batch of long polls.
#[test]
fn test_deadline_backlog_keeps_pace_with_extra_completions() {
    /// Requests in the storm, three budgets.
    const REQUESTS: usize = 3 * BUDGET as usize;

    /// Unrelated receives made ready as the storm begins to time out.
    const EXTRA: usize = 40;

    /// Time from the storm's setup to its deadline.
    const LEAD: Duration = Duration::from_millis(200);

    for size in [128, 1024] {
        Runner::new(config().with_ring_size(NZU32!(size))).start(move |context| async move {
            // A task that requeues itself after polling for twice the slice.
            let polls = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let spinner = context.child("spinner").spawn({
                let polls = polls.clone();
                let stop = stop.clone();
                move |_| async move {
                    while !stop.load(Ordering::Relaxed) {
                        let began = Instant::now();
                        while began.elapsed() < 2 * BACKLOG_SLICE {
                            std::hint::spin_loop();
                        }
                        polls.fetch_add(1, Ordering::Relaxed);
                        reschedule().await;
                    }
                }
            });

            // Build a receive of one byte on `fd`.
            let receive = |fd: Arc<OwnedFd>, deadline| {
                Operation::register(Request::Recv(RecvRequest {
                    fd,
                    buf: IoBufMut::zeroed(1),
                    offset: 0,
                    len: 1,
                    exact: true,
                    deadline,
                }))
            };

            // The storm, run beside the spinner.
            let storm = context.child("storm").spawn({
                let polls = polls.clone();
                move |_| async move {
                    // The storm's receives share a socket that never has data.
                    let (socket, _peer) = UnixStream::pair().unwrap();
                    let fd: Arc<OwnedFd> = Arc::new(socket.into());
                    let deadline = Instant::now() + LEAD;
                    let requests: Vec<_> = (0..REQUESTS)
                        .map(|_| receive(fd.clone(), Some(deadline)))
                        .collect();

                    // Unrelated receives, each on its own socket.
                    let mut peers = Vec::new();
                    let mut extra = Vec::new();
                    for _ in 0..EXTRA {
                        let (socket, peer) = UnixStream::pair().unwrap();
                        extra.push(receive(Arc::new(socket.into()), None));
                        peers.push(peer);
                    }

                    // Every request reaches the kernel before the deadline.
                    let in_flight = || {
                        let local = Local::current().unwrap();
                        let local = local.borrow();
                        in_flight(local.driver())
                    };
                    while in_flight() < REQUESTS + EXTRA {
                        assert!(Instant::now() < deadline, "the storm missed its deadline");
                        reschedule().await;
                    }

                    // Report the long polls counted when the first request timed
                    // out and when the last one did. Once the first times out,
                    // make the unrelated receives ready.
                    let mut first = None;
                    for request in requests {
                        assert!(matches!(
                            request.await,
                            Ok(RequestOutput::Recv(Err((_, Error::Timeout))))
                        ));
                        if first.is_none() {
                            first = Some(polls.load(Ordering::Relaxed));
                            for peer in &mut peers {
                                peer.write_all(b"x").unwrap();
                            }
                        }
                    }

                    // The unrelated receives complete with their bytes.
                    for request in extra {
                        assert!(matches!(request.await, Ok(RequestOutput::Recv(Ok(_)))));
                    }

                    (first.unwrap(), polls.load(Ordering::Relaxed))
                }
            });

            // Wait for the storm, then stop the spinner.
            let (first, last) = storm.await.unwrap();
            stop.store(true, Ordering::Relaxed);
            spinner.await.unwrap();

            // Every pass after the first followed a slice, not a full batch.
            assert!(
                last - first < BATCH_SIZE,
                "the storm (size: {size}) spanned {} long polls",
                last - first
            );
        });
    }
}

/// A task that completes on a worker other than the one that spawned it
/// leaves the task set there.
#[test]
fn test_task_completing_away_from_its_spawner_retires() {
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        let tasks = || context.shared.tasks.live();
        let baseline = tasks();
        let (finish, finished) = oneshot::channel::<()>();
        let task = context.child("traveller").spawn(|_| async move {
            let spawned_on = thread::current().id();
            finished.await.unwrap();
            (spawned_on, thread::current().id())
        });
        reschedule().await;
        assert_eq!(tasks(), baseline + 1);

        let (waker, other) = spawn_elsewhere(&context, async move {
            finish.send(()).unwrap();
        });
        waker.await.unwrap();
        let (spawned_on, completed_on) = task.await.unwrap();
        assert_eq!(spawned_on, thread::current().id());
        assert_eq!(completed_on, other);

        // The handle resolves inside the final poll, and the worker removes
        // the task once that poll returns.
        let deadline = Instant::now() + TEST_TIMEOUT;
        while tasks() != baseline {
            assert!(Instant::now() < deadline, "a completed task must retire");
            reschedule().await;
        }
    });
}

/// Shutdown while a task's poll runs on another worker. That poll can still
/// forward a receive registered on worker zero, whose mailbox stays open until
/// every pool worker has finished polling, and poll a sleep registered there,
/// whose timers stay open as long. Teardown leaves the future to the poller.
/// The poller drops it on its own thread once the poll returns.
#[test]
fn test_shutdown_while_a_task_is_mid_poll_on_another_worker() {
    struct Dropped(Arc<Mutex<Option<ThreadId>>>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            assert!(Local::current().is_some());
            *self.0.lock() = Some(thread::current().id());
        }
    }

    let dropped = Arc::new(Mutex::new(None));
    let polled = Arc::new(Mutex::new(None));
    let forwarded = Arc::new(Mutex::new(None::<(String, String)>));
    let (socket, peer) = UnixStream::pair().unwrap();
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| {
        let dropped = dropped.clone();
        let polled = polled.clone();
        let forwarded = forwarded.clone();
        async move {
            // Registered on worker zero by these first polls. The silent peer
            // keeps the receive pending.
            let mut receive = Operation::register(Request::Recv(RecvRequest {
                fd: Arc::new(socket.into()),
                buf: IoBufMut::with_capacity(1),
                offset: 0,
                len: 1,
                exact: true,
                deadline: None,
            }));
            let mut sleep = Box::pin(context.sleep(Duration::from_secs(3600)));
            assert!(futures::poll!(&mut receive).is_pending());
            assert!(futures::poll!(&mut sleep).is_pending());

            // Registered without a handle, so no abort can end the task. Only
            // teardown's clear can, while the poll runs.
            let shared = context.shared.clone();
            let this: Arc<OnceLock<Task>> = Arc::new(OnceLock::new());
            let future = {
                let shared = shared.clone();
                let this = this.clone();
                let guard = Dropped(dropped);
                let started = polled.clone();
                poll_fn(move |_| {
                    let _ = &guard;
                    *started.lock() = Some(thread::current().id());
                    let deadline = Instant::now() + TEST_TIMEOUT;
                    while !shared.tasks.is_closed() {
                        assert!(
                            Instant::now() < deadline,
                            "the runner must close its task set"
                        );
                        std::hint::spin_loop();
                    }

                    // Give worker zero time to reach its drain, then poll the
                    // receive, which forwards through worker zero's mailbox,
                    // and the sleep, which locks worker zero's timers.
                    thread::sleep(Duration::from_millis(20));
                    let waker = futures::task::noop_waker();
                    let mut cx = TaskContext::from_waker(&waker);

                    let received = match Pin::new(&mut receive).poll(&mut cx) {
                        Poll::Pending => "pending".into(),
                        Poll::Ready(Ok(_)) => "ready".into(),
                        Poll::Ready(Err(error)) => format!("{error:?}"),
                    };

                    let slept = catch_unwind(AssertUnwindSafe(|| sleep.as_mut().poll(&mut cx)));

                    let slept = match slept {
                        Ok(Poll::Pending) => "pending".into(),
                        Ok(Poll::Ready(())) => "ready".into(),
                        Err(panic) => extract_panic_message(&*panic),
                    };

                    *forwarded.lock() = Some((received, slept));

                    // Return pending only once teardown has cleared the task
                    // during this poll.
                    while !cancelled(this.get().unwrap()) {
                        assert!(Instant::now() < deadline, "teardown must clear the task");
                        std::hint::spin_loop();
                    }
                    Poll::<()>::Pending
                })
            };
            let (task, runnable) = Task::new(future, &shared.tasks, Arc::downgrade(&shared.pool));
            assert!(this.set(task.clone()).is_ok());
            assert!(shared.tasks.insert(task).is_ok());

            // From outside the pool, so the runnable goes to the global queue
            // and worker one starts it while the root holds this worker.
            thread::spawn(move || runnable.spawn()).join().unwrap();
            let other = wait_started(&polled);
            assert_ne!(other, thread::current().id());
        }
    });

    assert_eq!(
        *forwarded.lock(),
        Some(("pending".into(), "pending".into()))
    );
    let poller = polled.lock().expect("the task must have polled");
    assert_eq!(
        *dropped.lock(),
        Some(poller),
        "the future must drop on its poller"
    );

    drop(peer);
}

/// Shutdown while worker zero holds a forward it took from its mailbox but has
/// not applied. A batch of root wakes ahead of the forward completes the root
/// first. The task that sent the forward is still mid-poll on another worker,
/// so its receive stays pending until every pool worker has finished polling.
#[test]
fn test_shutdown_retains_a_taken_forward_until_polling_ends() {
    let forwarded = Arc::new(Mutex::new(None::<String>));
    let (socket, peer) = UnixStream::pair().unwrap();
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| {
        let forwarded = forwarded.clone();
        async move {
            // Registered on worker zero by this first poll. The silent peer
            // keeps it pending.
            let mut receive = Operation::register(Request::Recv(RecvRequest {
                fd: Arc::new(socket.into()),
                buf: IoBufMut::with_capacity(1),
                offset: 0,
                len: 1,
                exact: true,
                deadline: None,
            }));

            assert!(futures::poll!(&mut receive).is_pending());
            let root = poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;

            // Registered without a handle, so no abort can end the task. Only
            // teardown's clear can, while the poll runs.
            let shared = context.shared.clone();
            let this: Arc<OnceLock<Task>> = Arc::new(OnceLock::new());
            let queued = Arc::new(AtomicBool::new(false));
            let future = {
                let this = this.clone();
                let queued = queued.clone();
                poll_fn(move |_| {
                    let waker = futures::task::noop_waker();
                    let mut cx = TaskContext::from_waker(&waker);

                    // Queue a full batch of root wakes on worker zero, then
                    // the receive's forward behind them.
                    for _ in 0..BATCH_SIZE {
                        root.wake_by_ref();
                    }

                    assert!(Pin::new(&mut receive).poll(&mut cx).is_pending());
                    queued.store(true, Ordering::Release);

                    // Teardown clears this task once worker zero has begun
                    // its cleanup. Poll the receive again while still
                    // mid-poll.
                    let deadline = Instant::now() + TEST_TIMEOUT;

                    while !cancelled(this.get().unwrap()) {
                        assert!(Instant::now() < deadline, "teardown must clear the task");
                        std::hint::spin_loop();
                    }

                    *forwarded.lock() = Some(match Pin::new(&mut receive).poll(&mut cx) {
                        Poll::Pending => "pending".into(),
                        Poll::Ready(Ok(_)) => "ready".into(),
                        Poll::Ready(Err(error)) => format!("{error:?}"),
                    });

                    Poll::<()>::Pending
                })
            };
            let (task, runnable) = Task::new(future, &shared.tasks, Arc::downgrade(&shared.pool));
            assert!(this.set(task.clone()).is_ok());
            assert!(shared.tasks.insert(task).is_ok());

            // From outside the pool, so worker one starts it while the root
            // holds this worker until every message is queued, and this worker
            // takes the wakes and the forward in one batch.
            thread::spawn(move || runnable.spawn()).join().unwrap();
            let deadline = Instant::now() + TEST_TIMEOUT;
            while !queued.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "the messages must queue");
                std::hint::spin_loop();
            }

            // Return pending once without waking, so the batch's root wakes
            // poll the root again and it completes before the forward applies.
            let mut yielded = false;
            poll_fn(move |_| {
                if mem::replace(&mut yielded, true) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }
    });

    assert_eq!(forwarded.lock().as_deref(), Some("pending"));

    drop(peer);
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

/// Teardown clears two idle tasks whose destructors wake each other, so
/// whichever is cleared first wakes the other while it is still idle, on a
/// closing worker. The closing worker's wake goes to the closed global queue,
/// which discards it, so no runnable stays in its run queue.
#[test]
fn test_wake_from_a_destructor_during_teardown_leaves_no_runnable() {
    struct WakeOther(Arc<Mutex<Option<Waker>>>);
    impl Drop for WakeOther {
        fn drop(&mut self) {
            if let Some(waker) = self.0.lock().take() {
                waker.wake();
            }
        }
    }
    for workers in [1, 2] {
        Runner::new(config().with_worker_threads(NZUsize!(workers))).start(|context| async move {
            let slots = [(); 2].map(|_| Arc::new(Mutex::new(None::<Waker>)));
            for (own, other) in [(0, 1), (1, 0)] {
                let own = slots[own].clone();
                let guard = WakeOther(slots[other].clone());

                // Registered without a handle, so no abort wakes it first.
                let future = poll_fn(move |cx| {
                    let _ = &guard;
                    *own.lock() = Some(cx.waker().clone());
                    Poll::<()>::Pending
                });
                let shared = context.shared.clone();
                assert!(
                    Task::register(future, &shared.tasks, Arc::downgrade(&shared.pool)).is_ok()
                );
            }
            while slots.iter().any(|slot| slot.lock().is_none()) {
                reschedule().await;
            }
        });
    }
}

/// A pool worker that fails during shutdown, after the pool has closed, still
/// fails the runner.
#[test]
fn test_pool_worker_failure_during_shutdown_fails_the_runner() {
    let kept = KeptPool::default();
    let keeper = kept.clone();

    // The faulty task's handle outlives the runner, so the task stays pending
    // until shutdown. It is dropped before the pool's check because an abort
    // that races the task's poll leaves the task's waker with the handle.
    let handle = Arc::new(Mutex::new(None));
    let result = catch_unwind(AssertUnwindSafe(|| {
        let slot = handle.clone();
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            keeper.keep(&context);
            let (faulty, _) = spawn_elsewhere(&context, {
                let context = context.child("faulty");
                async move {
                    let sleep = context.sleep(Duration::from_secs(3600));
                    let mut sleep = pin!(sleep);
                    let waker = waker(Arc::new(PanicOnDrop));
                    assert!(
                        sleep
                            .as_mut()
                            .poll(&mut TaskContext::from_waker(&waker))
                            .is_pending()
                    );
                    drop(waker);
                    pending::<()>().await;
                }
            });
            *slot.lock() = Some(faulty);
        });
    }));
    let panic = result.expect_err("a pool worker failure during shutdown must fail the runner");
    assert!(
        extract_panic_message(&*panic).contains("injected pool worker failure during shutdown")
    );
    drop(handle.lock().take());
    kept.check();
}

/// An unwind between the root and the runner's shutdown still stops the other
/// pool workers, so worker zero's cleanup does not wait for them forever.
#[test]
fn test_unwind_before_shutdown_stops_the_pool() {
    let (done, finished) = mpsc::channel();
    let kept = KeptPool::default();
    let keeper = kept.clone();
    thread::spawn(move || {
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| {
                keeper.keep(&context);
                BEFORE_ABORT.with(|slot| {
                    *slot.borrow_mut() =
                        Some(Box::new(|| panic!("injected unwind before the abort")));
                });
                async {}
            })
        }));
        let _ = done.send(result.map_err(|panic| extract_panic_message(&*panic)));
    });
    let result = finished
        .recv_timeout(TEST_TIMEOUT)
        .expect("worker zero must stop the pool workers it waits for");
    assert!(
        result
            .unwrap_err()
            .contains("injected unwind before the abort")
    );
    kept.check();
}

/// A worker that unwinds while published as idle, here from a hook just before
/// it waits, withdraws its idle bit on the way out, so the runner fails with
/// that panic and the pool's idle state is clean.
#[test]
fn test_unwind_while_published_restores_the_idle_state() {
    let kept = KeptPool::default();
    let keeper = kept.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            keeper.keep(&context);
            let pool = context.shared.pool.clone();

            // Worker one's first park must have waited, or the push below could
            // claim it before the hook and strand the task.
            spin_until(|| is_waiting(&pool, 1), "worker one must park");
            on_next_park(&pool, 1, ParkPoint::BeforeWait, || {
                panic!("injected unwind while published")
            });

            // Waking worker one sends it through its loop to that park, and its
            // failure then interrupts the root.
            let _ = spawn_elsewhere(&context, async {});
            pending::<()>().await;
        });
    }));
    let panic = result.expect_err("a pool worker failure must fail the runner");
    assert!(extract_panic_message(&*panic).contains("injected unwind while published"));
    kept.check();
}

/// A task panic published while the root's state is destroyed is not observed,
/// since task panics interrupt only a running root.
#[test]
fn test_task_panic_during_root_destruction_is_not_observed() {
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
        assert_eq!(
            result.map_err(|panic| extract_panic_message(&*panic)),
            Ok(7)
        );
    }
}

/// A pool worker that fails while the pool is open, with a runnable still in
/// its run queue, interrupts the root, and shutdown discards that runnable
/// once the pool has closed.
#[test]
fn test_failed_pool_worker_with_queued_runnables_shuts_down() {
    for catch in [false, true] {
        let kept = KeptPool::default();
        let keeper = kept.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            let cfg = config()
                .with_worker_threads(NZUsize!(2))
                .with_catch_panics(catch);
            Runner::new(cfg).start(|context| async move {
                keeper.keep(&context);
                let armed = Arc::new(AtomicBool::new(false));
                let (handle, _) = spawn_elsewhere(&context, {
                    let context = context.child("faulty");
                    let armed = armed.clone();
                    async move {
                        // Task A goes idle, leaving its waker. The root holds
                        // worker zero until the timer below is registered, so
                        // only this worker polls A, and A's poll has returned
                        // once this task sees its waker.
                        let trigger = Arc::new(WakeThenPanic(Mutex::new(None)));
                        let a = context.child("a").spawn({
                            let trigger = trigger.clone();
                            move |_| {
                                poll_fn(move |cx| {
                                    *trigger.0.lock() = Some(cx.waker().clone());
                                    Poll::<()>::Pending
                                })
                            }
                        });
                        let deadline = Instant::now() + TEST_TIMEOUT;
                        while trigger.0.lock().is_none() {
                            assert!(Instant::now() < deadline, "task A must be polled");
                            reschedule().await;
                        }

                        // The timer's callback wakes A into the run queue of
                        // the worker holding the timer, then fails that worker.
                        let sleep = context.sleep(Duration::from_millis(20));
                        let mut sleep = pin!(sleep);
                        let waker = waker(trigger);
                        assert!(
                            sleep
                                .as_mut()
                                .poll(&mut TaskContext::from_waker(&waker))
                                .is_pending()
                        );
                        armed.store(true, Ordering::SeqCst);
                        let _ = a.await;
                    }
                });
                spin_until(
                    || armed.load(Ordering::SeqCst),
                    "the faulty task must register its timer",
                );
                let _ = handle.await;
                pending::<()>().await;
            });
        }));
        let panic = result.expect_err("a pool worker failure must fail the runner");
        assert!(extract_panic_message(&*panic).contains("injected pool worker callback failure"));
        assert!(Local::current().is_none());
        kept.check();
    }
}

/// Pending operations registered on several pool workers leave the aggregate
/// gauge at zero once shutdown has retired them.
#[test]
fn test_pending_operations_gauge_returns_to_zero_across_workers() {
    let mut peers = Vec::new();
    let shared = Runner::new(config().with_worker_threads(NZUsize!(4))).start(|context| {
        let mut sockets = Vec::new();
        for _ in 0..6 {
            let (socket, peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            sockets.push(socket);
            peers.push(peer);
        }
        async move {
            for (index, socket) in sockets.into_iter().enumerate() {
                let task = async move {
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
                };
                if index == 0 {
                    context.child("here").spawn(move |_| task);
                    reschedule().await;
                } else {
                    let (handle, _) = spawn_elsewhere(&context, task);
                    mem::forget(handle);
                }
            }

            // Let every worker submit its receive.
            context.sleep(Duration::from_millis(20)).await;
            assert!(context.shared.pending_operations.get() > 0);
            context.shared.clone()
        }
    });
    assert_eq!(shared.pending_operations.get(), 0);
    drop(peers);
}

/// Every runnable is accounted for once when a full run queue overflows while a
/// thief steals from it and the pool closes. Every future is dropped once, and
/// every task cell is freed.
///
/// All three workers are busy while one wakes one more idle task than its run
/// queue holds into that run queue, so the last push overflows. Before the
/// batch reaches the global queue, another worker steals from the half the run
/// queue kept and polls what it took, and the pool closes, so the global queue
/// refuses the batch and its runnables are discarded.
#[test]
fn test_overflow_racing_a_thief_and_shutdown_accounts_for_every_runnable() {
    /// One more task than a run queue holds, so waking them all overflows it.
    const TASKS: usize = CAPACITY + 1;
    let drops = Arc::new(AtomicUsize::new(0));
    let polled = Arc::new(AtomicUsize::new(0));
    let ran = Arc::new(AtomicUsize::new(0));
    let retained = Arc::new(Mutex::new(None));
    let watcher = Arc::new(Mutex::new(None));
    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| {
        let drops = drops.clone();
        let polled = polled.clone();
        let ran = ran.clone();
        let retained = retained.clone();
        let watcher = watcher.clone();
        async move {
            let pool = context.shared.pool.clone();
            *retained.lock() = Some(pool.clone());
            let mut senders = Vec::new();
            for _ in 0..TASKS {
                let (sender, receiver) = oneshot::channel::<()>();
                senders.push(sender);
                let guard = DropCount(drops.clone());
                let polled = polled.clone();
                let ran = ran.clone();
                context.child("queued").spawn(move |_| async move {
                    let _guard = guard;
                    polled.fetch_add(1, Ordering::SeqCst);
                    if receiver.await.is_ok() {
                        ran.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }

            // Once every task has been polled and then every worker waits,
            // every task is idle and none has a runnable left, and a worker
            // seen waiting afterwards has finished its poll. The root then
            // holds worker zero until the overflow releases it, a spinning task
            // holds worker one, and the driver runs on worker two.
            let (go, idle) = oneshot::channel::<()>();
            let spinning = Arc::new(AtomicBool::new(false));
            let release_root = Arc::new(AtomicBool::new(false));
            *watcher.lock() = Some(thread::spawn({
                let spinning = spinning.clone();
                let release_root = release_root.clone();
                let ran = ran.clone();
                let spinner = context.child("spinner");
                let driver = context.child("driver");
                move || {
                    spin_until(
                        || polled.load(Ordering::SeqCst) == TASKS,
                        "every task must be polled",
                    );
                    wait_until_every_worker_waits(&pool);
                    go.send(()).unwrap();
                    spin_until(|| spinning.load(Ordering::SeqCst), "the root must resume");

                    let release_spinner = Arc::new(AtomicBool::new(false));
                    let spinner_started = Arc::new(AtomicBool::new(false));
                    spinner.spawn({
                        let release_spinner = release_spinner.clone();
                        let spinner_started = spinner_started.clone();
                        move |_| async move {
                            spinner_started.store(true, Ordering::SeqCst);
                            while !release_spinner.load(Ordering::SeqCst) {
                                std::hint::spin_loop();
                            }
                        }
                    });
                    spin_until(
                        || spinner_started.load(Ordering::SeqCst),
                        "the spinning task must start",
                    );

                    // The overflow lets the spinning worker steal from the kept
                    // half and poll what it took, then lets the pool close
                    // before the batch reaches the global queue.
                    on_next_overflow(&pool, {
                        let pool = pool.clone();
                        move || {
                            release_spinner.store(true, Ordering::SeqCst);
                            spin_until(
                                || ran.load(Ordering::SeqCst) >= 1,
                                "a thief must poll the kept half",
                            );
                            release_root.store(true, Ordering::SeqCst);
                            spin_until(|| pool.is_closed(), "the pool must close");
                        }
                    });
                    driver.spawn(move |_| async move {
                        for sender in senders {
                            let _ = sender.send(());
                        }
                    });
                }
            }));
            idle.await.unwrap();
            spinning.store(true, Ordering::SeqCst);
            spin_until(
                || release_root.load(Ordering::SeqCst),
                "the overflow must release the root",
            );
        }
    });
    watcher.lock().take().unwrap().join().unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), TASKS);
    assert!(ran.load(Ordering::SeqCst) >= 1);

    // Every task cell was freed, so no runnable leaked in a run queue or a
    // batch, and dropping the pool checks its idle state.
    check_pool(retained.lock().take().unwrap());
}

/// A parked worker steals tasks queued behind a long poll. The push that leaves
/// the backlog stealable wakes it, and it takes half of what remains each time
/// it runs dry, so all but a lone last one run elsewhere while the poll lasts.
/// Waking exactly two tasks checks the kick's threshold.
#[test]
fn test_tasks_queued_behind_a_long_poll_wake_a_parked_worker_to_steal() {
    for woken in [2, 8] {
        Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
            let root = thread::current().id();
            let pool = context.shared.pool.clone();
            let elsewhere = Arc::new(AtomicUsize::new(0));
            let mut senders = Vec::new();
            let mut tasks = Vec::new();
            for _ in 0..woken {
                let (sender, receiver) = oneshot::channel::<()>();
                senders.push(sender);
                let elsewhere = elsewhere.clone();
                tasks.push(context.child("queued").spawn(move |_| async move {
                    receiver.await.unwrap();
                    if thread::current().id() != root {
                        elsewhere.fetch_add(1, Ordering::SeqCst);
                    }
                }));
            }

            // Once both workers wait, every task's first poll has returned, so
            // each is idle and worker one is parked.
            every_worker_waits(&pool).await;

            // Wake every task into this worker's run queue, then stay in the
            // root's poll, as a long poll would.
            for sender in senders {
                sender.send(()).unwrap();
            }
            spin_until(
                || elsewhere.load(Ordering::SeqCst) >= woken - 1,
                "tasks queued behind the long poll must be stolen",
            );
            for task in tasks {
                task.await.unwrap();
            }
        });
    }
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

/// A worker a wake claimed returns the count it inherited before it polls a
/// task, so a kick from inside that poll reaches a parked worker. A foreign
/// spawn claims worker one. Its task wakes two idle tasks into worker one's run
/// queue and blocks until another worker has run one, while the root holds
/// worker zero.
#[test]
fn test_task_poll_returns_an_inherited_count() {
    Runner::new(config().with_worker_threads(NZUsize!(3))).start(|context| async move {
        let pool = context.shared.pool.clone();
        let woken = Recorded::spawn(&context, 2);

        // Once every worker waits, both tasks are idle.
        every_worker_waits(&pool).await;

        // The foreign spawn claims the lowest parked worker, worker one. It
        // polls the task holding the count its wake took, unless it returned
        // the count first.
        let (_, other) = spawn_elsewhere(&context, {
            let wakers = woken.wakers.clone();
            let ran = woken.ran.clone();
            async move {
                for waker in mem::take(&mut *wakers.lock()) {
                    waker.wake();
                }
                spin_until(
                    || ran.load(Ordering::SeqCst) != 0,
                    "a parked worker must take the backlog behind the poll",
                );
            }
        });
        assert_ne!(other, thread::current().id());

        // The root holds this worker until a task has run.
        spin_until(|| woken.ran() != 0, "a task must run");
        for task in woken.tasks {
            task.await.unwrap();
        }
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

/// A worker whose last look after publishing finds a backlog that another run
/// queue gained meanwhile, while no worker holds a count, takes a count and
/// searches. When that search finds the backlog gone, the worker publishes
/// itself again and does not wait unpublished with a count held.
///
/// Worker one holds the count of its failed search before publishing until the
/// root has queued a backlog in its own run queue, then lets the root's worker
/// drain that backlog before the last look's search.
#[test]
fn test_failed_search_after_the_last_look_publishes_again() {
    Runner::new(config().with_worker_threads(NZUsize!(2))).start(|context| async move {
        let pool = context.shared.pool.clone();
        let backlog = Recorded::spawn(&context, 2);

        // Once every worker waits, both tasks are idle and worker one is
        // parked.
        every_worker_waits(&pool).await;

        // Worker one, holding the count of a search that found nothing,
        // waits before it publishes until the root's run queue holds a
        // stealable backlog. Once its last look has taken a count to search,
        // it lets the root's worker drain that backlog before the search.
        let searching = Arc::new(AtomicBool::new(false));
        let drain = Arc::new(AtomicBool::new(false));
        let checked = Arc::new(AtomicBool::new(false));
        on_next_park(&pool, 1, ParkPoint::BeforeIdle, {
            let pool = pool.clone();
            let searching = searching.clone();
            let drain = drain.clone();
            let ran = backlog.ran.clone();
            move || {
                assert_eq!(
                    pool.idle().search_count(),
                    1,
                    "a failed search must keep its count"
                );
                on_wake_point(WakePoint::BeforeParkSearch, move || {
                    drain.store(true, Ordering::SeqCst);
                    spin_until(
                        || ran.load(Ordering::SeqCst) == 2,
                        "the root's worker must drain its run queue",
                    );
                });
                searching.store(true, Ordering::SeqCst);
                spin_until(
                    || pool.queue(0).is_stealable(),
                    "the root must queue a stealable backlog",
                );
            }
        });
        on_next_park(&pool, 1, ParkPoint::BeforeWait, {
            let pool = pool.clone();
            let checked = checked.clone();
            move || {
                assert!(pool.idle().is_idle(1), "worker one must wait published");
                assert_eq!(
                    pool.idle().search_count(),
                    0,
                    "worker one must wait without a count"
                );
                checked.store(true, Ordering::SeqCst);
            }
        });

        // A foreign spawn claims worker one, the lowest parked worker. It runs
        // the task and then searches on its way back to park.
        let (_, other) = spawn_elsewhere(&context, async {});
        assert_ne!(other, thread::current().id());
        spin_until(
            || searching.load(Ordering::SeqCst),
            "worker one must search",
        );

        // Wake both tasks into this worker's run queue. The kick finds the
        // count held. Once worker one has taken a count to search, this worker
        // polls both tasks, so the search finds nothing.
        backlog.wake();
        spin_until(
            || drain.load(Ordering::SeqCst),
            "worker one must take a count to search",
        );
        reschedule().await;
        assert_eq!(backlog.ran(), 2);
        spin_until(
            || checked.load(Ordering::SeqCst),
            "worker one must park again",
        );
        for task in backlog.tasks {
            task.await.unwrap();
        }
    });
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

/// A paged replay keeps reads in flight between fills. The task that issued them may close its
/// worker before they are observed, which discards their registrations whether they are still
/// pending or have landed unobserved. The replay then reads those pages again on demand, so a
/// partly consumed replay handed to another task still yields every byte.
#[rstest::rstest]
fn test_paged_replay_survives_the_worker_that_issued_its_reads_closing(
    #[values(false, true)] dedicated: bool,
    #[values(false, true)] landed: bool,
) {
    use crate::{
        Clock as _, ReadOptions,
        buffer::paged::{CHECKSUM_SIZE, CacheRef, Writer},
    };
    use bytes::Buf as _;
    use commonware_utils::{NZU16, NZUsize};

    Runner::new(config()).start(|context| async move {
        // A sixteen page replay buffer over sixty-four pages splits into four page batches, so
        // the child's first fill leaves three batches in flight on its worker.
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
                    context.sleep(Duration::from_millis(50)).await;
                }
                replay
            })
            .await
            .unwrap();

        // Handle completion can precede worker cleanup. Wait for the worker to retire so its
        // registrations are gone before the replay is driven again.
        poll_fn(|cx| {
            let done = if dedicated {
                context.shared.dedicated.state().live == 0
            } else {
                context.shared.blocking.state().reservations == 0
            };
            if done {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;

        assert!(replay.ensure(data.len()).await.unwrap());
        assert_eq!(replay.copy_to_bytes(data.len()).as_ref(), data);
        assert!(!replay.ensure(1).await.unwrap());
    });
}

/// Direct reads registered on a dedicated worker complete when a plain thread observes them while
/// that worker lives. A pending handle does not keep the worker alive, so a handle first observed
/// after the worker finished its cleanup, or after the runner shut down, reports closure.
#[test]
#[allow(clippy::async_yields_async)]
fn test_direct_reads_outlive_their_origin_worker() {
    static RANGES: [(u64, usize); 4] = [(0, 4096), (100, 5000), (4096, 0), (8000, 4288)];
    let unobserved = Runner::new(config()).start(|context| async move {
        // A blob of three blocks of patterned bytes, and a check of a batch's buffers against it.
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

        // Observed from a plain thread while the origin worker services the reads.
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
        poll_fn(|cx| {
            if context.shared.dedicated.state().live == 0 {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;

        // The reads were never observed while their origin lived, so they report closure.
        let result = thread::spawn(move || block_on(handle)).join().unwrap();
        assert!(matches!(result, Err(Error::ReadFailed)));

        // First observed after the runner shut down.
        blob.start_read_many(&RANGES, ReadOptions::DONT_CACHE).await
    });

    // The runner shut down before the handle was first polled, so it reports closure.
    assert!(matches!(block_on(unobserved), Err(Error::ReadFailed)));
}

/// A storm of sleeps due at once, each owned by a task of its own, beside a
/// task that requeues itself, with short polls and with polls that outlast the
/// backlog slice. An expiry pass fires no more sleeps than the run queue has
/// room for, so the storm never overflows the queue, which would move its
/// newest runnables, the requeued task among them, behind the storm in the
/// global queue. The requeued task keeps its turn, so no more sleepers than
/// the queue holds complete between two of its polls.
#[test]
fn test_expiry_storm_keeps_a_requeued_task_in_the_run_queue() {
    /// Sleeping tasks, sixteen budgets' worth.
    const SLEEPERS: usize = 16 * BUDGET as usize;

    /// Time from the storm's setup to its deadline, by which every sleeper
    /// must have registered, with ample room for a slow host.
    const LEAD: Duration = Duration::from_millis(500);

    for work in [Duration::ZERO, 2 * BACKLOG_SLICE] {
        Runner::new(config()).start(move |context| async move {
            // A task that requeues itself and records the most sleepers that
            // completed between two of its polls.
            let completed = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let spinner = context.child("spinner").spawn({
                let completed = completed.clone();
                let stop = stop.clone();
                move |_| async move {
                    let (mut seen, mut most) = (0, 0);

                    while !stop.load(Ordering::Relaxed) {
                        let now = completed.load(Ordering::Relaxed);
                        most = most.max(now - seen);
                        seen = now;
                        let began = Instant::now();

                        while began.elapsed() < work {
                            std::hint::spin_loop();
                        }

                        reschedule().await;
                    }

                    most
                }
            });

            // Every sleeper registers its sleep in its first poll.
            let registered = Arc::new(AtomicUsize::new(0));
            let deadline = SystemTime::now() + LEAD;
            let sleepers: Vec<_> = (0..SLEEPERS)
                .map(|_| {
                    let completed = completed.clone();
                    let registered = registered.clone();
                    context.child("sleeper").spawn(move |context| async move {
                        let mut sleep = pin!(context.sleep_until(deadline));
                        let mut polled = false;
                        poll_fn(|cx| {
                            let result = sleep.as_mut().poll(cx);

                            if !mem::replace(&mut polled, true) {
                                registered.fetch_add(1, Ordering::Relaxed);
                            }

                            result
                        })
                        .await;

                        completed.fetch_add(1, Ordering::Relaxed);
                    })
                })
                .collect();

            // Spawning the sleepers overflowed the run queue. Watch it from
            // the moment every sleeper waits.
            while registered.load(Ordering::Relaxed) < SLEEPERS {
                reschedule().await;
            }

            assert!(
                SystemTime::now() < deadline,
                "the storm's setup outlasted its lead"
            );

            let overflowed = Arc::new(AtomicBool::new(false));
            on_next_overflow(&context.shared.pool, {
                let overflowed = overflowed.clone();
                move || overflowed.store(true, Ordering::Relaxed)
            });

            for sleeper in sleepers {
                sleeper.await.unwrap();
            }

            stop.store(true, Ordering::Relaxed);
            let most = spinner.await.unwrap();

            assert!(
                most <= CAPACITY,
                "the requeued task waited for {most} sleepers with polls of {work:?}"
            );
            assert!(
                !overflowed.load(Ordering::Relaxed),
                "the storm overflowed the run queue with polls of {work:?}"
            );
        });
    }
}

/// A due sleep fires while the run queue stays full of tasks that requeue
/// themselves, since every expiry pass fires at least one sleep.
#[test]
fn test_due_sleep_fires_beside_a_full_run_queue() {
    Runner::new(config()).start(|context| async move {
        // The sleep registers in the sleeper's first poll, before the run
        // queue fills.
        let stop = Arc::new(AtomicBool::new(false));
        let registered = Arc::new(AtomicBool::new(false));
        let sleeper = context.child("sleeper").spawn({
            let stop = stop.clone();
            let registered = registered.clone();
            move |context| async move {
                registered.store(true, Ordering::Relaxed);
                context.sleep(Duration::from_millis(20)).await;
                stop.store(true, Ordering::Relaxed);
            }
        });

        while !registered.load(Ordering::Relaxed) {
            reschedule().await;
        }

        // Tasks that requeue themselves fill the run queue exactly, so every
        // service pass finds it without room.
        let spinners: Vec<_> = (0..CAPACITY)
            .map(|_| {
                let stop = stop.clone();
                context.child("spinner").spawn(move |_| async move {
                    while !stop.load(Ordering::Relaxed) {
                        reschedule().await;
                    }
                })
            })
            .collect();

        // A watchdog thread raises an alarm if the sleep starves, so the test
        // fails rather than hangs. It waits on a channel, not on a timer.
        let (finished, done) = mpsc::channel::<()>();
        let (alarm, alarmed) = oneshot::channel::<()>();
        let watchdog = thread::spawn(move || {
            if done.recv_timeout(Duration::from_secs(5)).is_err() {
                let _ = alarm.send(());
            }
        });

        select! {
            result = sleeper => result.unwrap(),
            _ = alarmed => {
                stop.store(true, Ordering::Relaxed);
                panic!("a full run queue starved a due sleep");
            },
        }

        finished.send(()).unwrap();
        watchdog.join().unwrap();

        for spinner in spinners {
            spinner.await.unwrap();
        }
    });
}
