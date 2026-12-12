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
            park::{
                Parker, Unparker,
                tests::{notifications, waiting, wake_spuriously},
            },
            request::{RecvRequest, Request, RequestOutput, SyncRequest},
            waiter::{Observer, WaiterId},
        },
        operation::{Operation, start_sync},
        placement::{Shape, tests as placement_tests},
        sched::{
            idle::tests::{WakePoint, on_wake_point},
            pool::{MIN_SPAN, tests::on_next_overflow},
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
    *,
};
use crate::{
    Blob as _, IoBufMut, IoBufsMut, Listener as _, Metrics as _, Network as _, ReadOptions,
    Resolver as _, Runner as _, Sink as _, Storage as _, Strategizer as _, Stream as _,
    WriteOptions,
    utils::{extract_panic_message, reschedule},
};
use commonware_parallel::{Strategy as _, placement::Home};
use commonware_utils::{NZUsize, channel::oneshot, sync::OwnedAsyncMutexGuard};
use futures::{
    FutureExt,
    executor::block_on,
    future::{pending, poll_fn},
    task::{ArcWake, waker},
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    fs::{self, File},
    future::{Pending, Ready},
    io::{self, Write as _},
    os::{fd::OwnedFd, unix::net::UnixStream},
    panic::panic_any,
    process::Command,
    ptr,
    sync::{
        OnceLock, Weak,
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
    Some(inject_worker_fault(&shared.workers, WorkerFault::Startup))
}

/// Clear the current thread's parking assertion when its test root finishes or unwinds.
struct ParkGuard;

impl Drop for ParkGuard {
    fn drop(&mut self) {
        FORBID_PARK.set(false);
    }
}

/// One event intercepted within a selected runner's worker lifecycle.
enum WorkerFault {
    /// Reject thread creation after taking ownership of its launch payload.
    Launch,
    /// Fail io_uring ring initialization on the newly created worker thread.
    Startup,
    /// Pause a worker after it releases its registration.
    AfterRelease(Box<dyn FnOnce() + Send>),
}

/// Fault state shared between a test and its dedicated worker threads.
struct WorkerFaultEntry {
    /// Worker registry identity without retaining the runtime's shared services.
    workers: Weak<Workers>,
    /// Event consumed once, leaving the registration until its guard drops.
    fault: Option<WorkerFault>,
}

/// Scoped injections indexed by registry so parallel runners cannot share faults.
static WORKER_FAULTS: Mutex<Vec<WorkerFaultEntry>> = Mutex::new(Vec::new());

/// Remove a runner's injection on scope exit, including if it was never consumed.
struct WorkerFaultGuard(Weak<Workers>);

impl Drop for WorkerFaultGuard {
    fn drop(&mut self) {
        let entry = {
            let mut faults = WORKER_FAULTS.lock();
            let index = faults
                .iter()
                .position(|entry| entry.workers.ptr_eq(&self.0))
                .expect("worker fault registration missing");
            faults.swap_remove(index)
        };

        // An unused callback can own arbitrary captures. Drop it after unlocking.
        drop(entry);
    }
}

/// Install a single lifecycle injection until the returned guard is dropped.
fn inject_worker_fault(registry: &Arc<Workers>, fault: WorkerFault) -> WorkerFaultGuard {
    let registry = Arc::downgrade(registry);
    let mut faults = WORKER_FAULTS.lock();
    assert!(
        !faults.iter().any(|entry| entry.workers.ptr_eq(&registry)),
        "worker fault already installed"
    );
    faults.push(WorkerFaultEntry {
        workers: registry.clone(),
        fault: Some(fault),
    });
    WorkerFaultGuard(registry)
}

/// Detach the selected event so it can run without holding the injection lock.
fn take_worker_fault(
    registry: &Arc<Workers>,
    matches: impl FnOnce(&WorkerFault) -> bool,
) -> Option<WorkerFault> {
    let mut faults = WORKER_FAULTS.lock();
    let entry = faults
        .iter_mut()
        .find(|entry| ptr::eq(entry.workers.as_ptr(), Arc::as_ptr(registry)))?;

    if entry.fault.as_ref().is_some_and(matches) {
        entry.fault.take()
    } else {
        None
    }
}

/// Model a rejected thread destroying its payload before reporting launch failure.
pub(super) fn before_launch(payload: Launch) -> Launch {
    if take_worker_fault(&payload.active.0, |fault| {
        matches!(fault, WorkerFault::Launch)
    })
    .is_some()
    {
        // Dispose before raising the injected panic so a destructor can itself
        // panic without causing a second panic during unwinding.
        drop(payload);
        panic!("failed to spawn thread: injected worker launch failure");
    }

    payload
}

/// Reject native initialization before the io_uring ring is created, on the
/// worker an injected fault selects or on the thread that armed
/// `FAIL_STARTUP`.
pub(super) fn before_startup(registry: &Arc<Workers>) -> io::Result<()> {
    if FAIL_STARTUP.take()
        || take_worker_fault(registry, |fault| matches!(fault, WorkerFault::Startup)).is_some()
    {
        return Err(io::Error::other(
            "injected native worker initialization failure",
        ));
    }

    Ok(())
}

/// Run a one-shot callback after the worker count and its lock have been released.
pub(super) fn after_release(registry: &Arc<Workers>) {
    if let Some(WorkerFault::AfterRelease(callback)) = take_worker_fault(registry, |fault| {
        matches!(fault, WorkerFault::AfterRelease(_))
    }) {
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

/// Rejected future whose destructor checks that worker tracking still covers it.
struct RejectedPayload {
    /// Worker registry kept unlocked with one active worker during disposal.
    workers: Arc<Workers>,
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
        assert_eq!(self.workers.state.lock().active, 1);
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
            Runner::new(config().with_worker_threads(2)).start(|_| async {});
        }

        // A dedicated or blocking worker fails on its own thread while the
        // root runs, which closes the task's handle.
        "dedicated" | "dedicated_caught" | "blocking" => {
            let catch = case == "dedicated_caught";
            Runner::new(config().with_catch_panics(catch)).start(|context| async move {
                let _fault = inject_worker_fault(&context.shared.workers, WorkerFault::Startup);
                let worker = context.child("failed");
                let worker = if case == "blocking" {
                    worker.shared(true)
                } else {
                    worker.dedicated()
                };
                let failed = worker.spawn(|_| async {});
                assert!(matches!(failed.await, Err(Error::Closed)));

                // Keep the root active until it observes an uncaught failure.
                if !catch {
                    pending::<()>().await;
                }
            });
        }
        _ => panic!("unknown startup failure case {case}"),
    }));

    // Only caught task panics keep the runner running. Otherwise its failure
    // carries the startup error.
    match result {
        Ok(()) => assert_eq!(case, "dedicated_caught"),
        Err(panic) => {
            assert_ne!(case, "dedicated_caught");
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
        .with_worker_threads(1)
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
/// Does nothing on a dedicated worker.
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

/// Run a chain of `count` foreign spawns of the pool's tasks, each requested
/// by its predecessor's poll, and return the polls counted at each task's
/// poll, oldest first. A helper thread spins for each request and spawns the
/// next task, so a poll of the chain lasts about as long as a short poll, not
/// as long as starting a thread, and never waits for the helper. Each task
/// lands in the global queue after its predecessor's poll, so it waits at
/// least until the next forced look of a worker whose run queue stays busy.
async fn chain_quick_foreign_spawns(
    context: Context,
    polls: Arc<AtomicUsize>,
    count: usize,
) -> Vec<usize> {
    let records = Arc::new(Mutex::new(Vec::new()));
    let requested = Arc::new(AtomicUsize::new(1));
    let (done, finished) = oneshot::channel();
    let helper = thread::spawn({
        let records = records.clone();
        move || {
            let mut done = Some(done);
            for link in 0..count {
                while requested.load(Ordering::Acquire) <= link {
                    std::hint::spin_loop();
                }
                let (records, polls, asked) = (records.clone(), polls.clone(), requested.clone());
                let done = if link + 1 == count { done.take() } else { None };
                context.child("foreign").spawn(move |_| async move {
                    records.lock().push(polls.load(Ordering::Relaxed));
                    match done {
                        Some(done) => drop(done.send(())),
                        None => drop(asked.fetch_add(1, Ordering::Release)),
                    }
                });
            }
        }
    });
    finished.await.unwrap();
    helper.join().unwrap();
    records.lock().clone()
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
        Runner::new(config().with_worker_threads(2)).start(move |context| async move {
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
/// Worker one, with a receive pending in its io_uring ring and holding a
/// claim's count, resumes from a spurious wake before the claim's notification.
/// A hook inserts an already due timer after the turn's own service, so on
/// worker one only the catch-up service can collect it in this turn, although
/// a peer can rescue it first. The timer's callback wakes two idle tasks into
/// worker one's run queue and blocks until worker two, parked, has run one of
/// them, while the root holds worker zero. A count held across the callback
/// would keep worker two asleep.
///
/// The hook also checks that the turn deferred its kernel service, and the
/// callback must start in that same turn. A worker that went round without the
/// catch-up would poll first and collect the timer in its next turn's own
/// service. Returning the count wakes worker two, which can rescue the timer
/// before worker one's catch-up reaches it. The callback then starts on worker
/// two, and that run says nothing about the catch-up.
fn catch_up_callback_after_the_count_returns(catch_up: CatchUp) {
    let after_search = matches!(catch_up, CatchUp::AfterSearch);
    Runner::new(config().with_worker_threads(3)).start(|context| async move {
        let pool = context.shared.pool.clone();

        // The search case needs a stealable backlog in the root's queue, which
        // the held count keeps from kicking. The callback wakes two tasks into
        // worker one's queue in every case.
        let backlog = Recorded::spawn(&context, 2 * usize::from(after_search));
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
        let receive = Arc::new(Mutex::new(None));
        on_next_park(&pool, 1, ParkPoint::AfterMessages, {
            let receive = receive.clone();
            move || {
                let fd: Arc<OwnedFd> = Arc::new(socket.into());
                *receive.lock() = Some(Operation::register(Request::Recv(RecvRequest {
                    fd,
                    buf: IoBufMut::with_capacity(1),
                    offset: 0,
                    len: 1,
                    exact: true,
                    deadline: None,
                })));
            }
        });
        pool.mailbox(1).unparker.unpark();
        spin_until(
            || {
                receive.lock().is_some()
                    && is_waiting(&pool, 1)
                    && is_waiting(&pool, 2)
                    && pool.idle().search_count() == 0
            },
            "worker one must register its receive and both workers must park again",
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
        // Pause a claim before its notification reaches worker one's word.
        // A spurious futex wake resumes that claimed worker without making
        // the turn busy or producing a user callback. Its pending receive
        // then permits deferred kernel service while it holds the count.
        let targets: Vec<_> = (0..pool.workers() as u32)
            .map(|index| {
                if index == 1 {
                    Parker::new().unparker()
                } else {
                    pool.mailbox(index).unparker.clone()
                }
            })
            .collect();
        let notification = notifications(&pool.mailbox(1).unparker);
        let reached = Arc::new(AtomicBool::new(false));
        let woke = Arc::new(AtomicBool::new(false));
        let point = if after_search {
            ParkPoint::BeforeIdle
        } else {
            ParkPoint::AfterMessages
        };
        on_next_park(&pool, 1, point, {
            let pool = pool.clone();
            let reached = reached.clone();
            let woke = woke.clone();
            move || {
                assert_eq!(notifications(&pool.mailbox(1).unparker), notification);
                assert_eq!(pool.idle().search_count(), 1);
                assert!(is_waiting(&pool, 2));
                reached.store(true, Ordering::SeqCst);
                if after_search {
                    spin_until(
                        || woke.load(Ordering::SeqCst) && pool.queue(0).is_stealable(),
                        "the root must queue a stealable backlog",
                    );
                }
                register();
                if let CatchUp::GoRound = catch_up {
                    assert!(pool.mailbox(1).send(Message::WakeRoot).is_ok());
                }
            }
        });
        pool.idle().kick_with_targets(&targets);
        spin_until(
            || {
                if reached.load(Ordering::SeqCst) {
                    return true;
                }
                wake_spuriously(&pool.mailbox(1).unparker);
                false
            },
            "worker one must resume the interrupted claim",
        );
        if after_search {
            backlog.wake();
            woke.store(true, Ordering::SeqCst);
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
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
    assert_eq!(defaults.worker_threads(), 2);
    assert_eq!(defaults.global_queue_interval(), 31);
    assert_eq!(defaults.storage_queue_depth(), 1024);
    assert_eq!(defaults.placement(), &Placement::Inherit);
    defaults.validate();

    // Runtime shares at either end of the range are valid.
    for share in [0.0, 1.0] {
        let mut valid = config().with_placement(Placement::Auto {
            runtime_share: Some(share),
            shape: Shape::Auto,
        });
        valid.validate();
    }

    let mut rounded = config().with_ring_size(3);
    rounded.validate();
    assert_eq!(rounded.ring_size(), 4);

    // Rounding must not admit zero or exceed the configured ring-size limit.
    for size in [0, 32_769, u32::MAX] {
        let mut invalid = config().with_ring_size(size);

        assert!(catch_unwind(AssertUnwindSafe(|| invalid.validate())).is_err());
    }

    // Check both timeout settings at the unsupported ends of the range.
    for timeout in [Duration::ZERO, MAX_TIMEOUT + Duration::from_nanos(1)] {
        for mut invalid in [
            config().with_connect_timeout(timeout),
            config().with_read_write_timeout(timeout),
        ] {
            assert!(catch_unwind(AssertUnwindSafe(|| invalid.validate())).is_err());
        }
    }

    let invalid_timeouts = [Duration::ZERO, MAX_TIMEOUT + Duration::from_nanos(1)]
        .map(|timeout| config().with_read_write_timeout(timeout));
    let invalid_spinner = config().with_idle_spinner(SpinnerConfig {
        budget_us: 2,
        max_budget_us: 1,
        ..SpinnerConfig::default()
    });
    let invalid_workers = [0, MAX_WORKERS + 1].map(|workers| config().with_worker_threads(workers));
    let invalid_interval = config().with_global_queue_interval(0);
    let invalid_depth = config().with_storage_queue_depth(0);

    // Shares outside 0 to 1, manual homes without workers, with a home that
    // lists no CPU or one a mask cannot hold, or with too many workers, and
    // manual homes that disagree with the configured single worker.
    let share = |share| Placement::Auto {
        runtime_share: Some(share),
        shape: Shape::Auto,
    };
    let manual = |worker_homes, strategy_groups| Placement::Manual {
        worker_homes,
        strategy_groups,
    };
    let home = |width, cpus: &[usize]| Home::new(NZUsize!(width), cpus.iter().copied());
    let invalid_placements = [
        share(-0.1),
        share(1.5),
        share(f32::NAN),
        manual(Vec::new(), Vec::new()),
        manual(vec![home(1, &[])], Vec::new()),
        manual(vec![home(1, &[usize::MAX])], Vec::new()),
        manual(vec![home(1, &[0])], vec![home(1, &[])]),
        manual(vec![home(MAX_WORKERS + 1, &[0])], Vec::new()),
        manual(vec![home(2, &[0])], Vec::new()),
    ]
    .map(|placement| config().with_placement(placement));

    for invalid in invalid_timeouts
        .into_iter()
        .chain([invalid_spinner, invalid_interval, invalid_depth])
        .chain(invalid_workers)
        .chain(invalid_placements)
    {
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
        .with_connect_timeout(MAX_TIMEOUT)
        .with_read_write_timeout(MAX_TIMEOUT);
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
fn test_blocking_parents_can_wait_for_ordinary_descendants() {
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
                        // worker available while this dedicated thread blocks.
                        assert_eq!(receiver.recv_timeout(TEST_TIMEOUT).unwrap(), ordinary);
                    }
                })
                .await
                .unwrap();
        }
    });
}

/// Takes return the two runnables of a pair one at a time, so the second runs
/// while the first, polled elsewhere, waits for it.
///
/// The root spawns two children with worker one parked, which pushes them into
/// the global queue as a pair (see `test_burst_export_and_poll_reset` for
/// the take-back itself). Whichever worker takes a child polls it alone, with
/// nothing more of the pair in its run queue. The first child spins until the
/// second has run, and the root's worker is free to run the second meanwhile.
/// A take that moved both into one worker's run queue would leave the second
/// behind the first, unmarked, where no other worker could take it.
#[test]
fn test_second_of_exported_pair_runs_while_first_waits() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        every_worker_waits(&pool).await;
        let first_started = Arc::new(AtomicBool::new(false));
        let second_ran = Arc::new(AtomicBool::new(false));
        let first = context.child("first").spawn({
            let first_started = first_started.clone();
            let second_ran = second_ran.clone();
            move |_| async move {
                first_started.store(true, Ordering::SeqCst);
                let end = Instant::now() + Duration::from_secs(1);
                while !second_ran.load(Ordering::SeqCst) && Instant::now() < end {
                    std::hint::spin_loop();
                }
                second_ran.load(Ordering::SeqCst)
            }
        });
        let second = context.child("second").spawn({
            let second_ran = second_ran.clone();
            move |_| async move {
                second_ran.store(true, Ordering::SeqCst);
            }
        });
        spin_until(
            || first_started.load(Ordering::SeqCst) || second_ran.load(Ordering::SeqCst),
            "a worker must start a child",
        );

        second.await.unwrap();
        assert!(
            first.await.unwrap(),
            "the second child waited behind the first while a worker was free"
        );
    });
}

/// A poll's lone spawn moves to a worker that looks for work while the poll
/// runs.
///
/// A spawn from outside the pool wakes worker one, which runs that task,
/// searches, and stops before it publishes itself idle until the root has
/// spawned. The root spawns one child and stays in its poll, so the child
/// stays queued alone, marked, on worker zero, and worker one's look before
/// it parks steals it.
#[test]
fn test_searching_peer_steals_lone_spawn_while_its_parent_polls() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        every_worker_waits(&pool).await;
        let searching = Arc::new(AtomicBool::new(false));
        let spawned = Arc::new(AtomicBool::new(false));
        on_next_park(&pool, 1, ParkPoint::BeforeIdle, {
            let (searching, spawned) = (searching.clone(), spawned.clone());
            move || {
                searching.store(true, Ordering::Release);
                spin_until(|| spawned.load(Ordering::Acquire), "parent never spawned");
            }
        });

        let spawner = context.child("trigger");
        let trigger = thread::spawn(move || spawner.spawn(|_| async {}))
            .join()
            .unwrap();
        spin_until(|| searching.load(Ordering::Acquire), "peer never searched");
        let parent = thread::current().id();
        let polled = Arc::new(AtomicBool::new(false));
        let child = context.child("lone").spawn({
            let polled = polled.clone();
            move |_| async move {
                polled.store(true, Ordering::Release);
                thread::current().id()
            }
        });
        assert!(!pool.has_global());
        spawned.store(true, Ordering::Release);
        spin_until(
            || polled.load(Ordering::Acquire),
            "peer left the lone spawn",
        );
        assert_ne!(child.await.unwrap(), parent);
        trigger.await.unwrap();
    });
}

/// A poll's lone spawn stays queued alone and marked on its spawner's worker
/// and wakes no parked worker, so it waits for a search or for its spawner's
/// poll to return.
#[test]
fn test_lone_spawn_waits_for_its_poll_to_return_with_a_parked_peer() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        every_worker_waits(&pool).await;
        let notified = notifications(&pool.mailbox(1).unparker);
        let child = context.child("lone").spawn(|_| async {});

        // Worker one would find the child stealable if it looked, but nothing
        // wakes it, so it stays published, and nothing went global.
        assert!(pool.has_stealable(1));
        assert!(!pool.has_global());
        assert!(pool.idle().is_idle(1));
        assert_eq!(pool.idle().search_count(), 0);
        assert_eq!(notifications(&pool.mailbox(1).unparker), notified);

        child.await.unwrap();
    });
}

/// A pair of spawns wakes two parked workers, so its children start even
/// while the first worker its push claims cannot run.
///
/// A spawn from outside the pool wakes worker one, which runs that task and
/// is then held, published idle, just before it waits. The root spawns two
/// children and stays in its poll. The pair's push claims worker one first,
/// which keeps the count the claim brings until it is released, so no return
/// of a count can hand the search on. Only the push's own wake of worker two
/// can start the children.
#[test]
fn test_pair_wakes_a_second_worker_for_its_children() {
    Runner::new(config().with_worker_threads(3)).start(|context| async move {
        let pool = context.shared.pool.clone();
        every_worker_waits(&pool).await;
        let held = Arc::new(AtomicBool::new(false));
        let released = Arc::new(AtomicBool::new(false));
        on_next_park(&pool, 1, ParkPoint::BeforeWait, {
            let (held, released) = (held.clone(), released.clone());
            move || {
                held.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + TEST_TIMEOUT;
                while !released.load(Ordering::SeqCst) && Instant::now() < deadline {
                    std::hint::spin_loop();
                }
            }
        });
        let spawner = context.child("trigger");
        let trigger = thread::spawn(move || spawner.spawn(|_| async {}))
            .join()
            .unwrap();
        spin_until(
            || held.load(Ordering::SeqCst),
            "worker one must reach its wait",
        );
        spin_until(
            || is_waiting(&pool, 2) && pool.idle().search_count() == 0,
            "worker two must wait",
        );

        let root = thread::current().id();
        let started = Arc::new(AtomicUsize::new(0));
        let children: Vec<_> = (0..2)
            .map(|_| {
                let started = started.clone();
                context.child("child").spawn(move |_| async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    thread::current().id()
                })
            })
            .collect();
        spin_until(
            || started.load(Ordering::SeqCst) == 2,
            "the pair's second wake must start the children",
        );
        released.store(true, Ordering::SeqCst);

        for child in children {
            assert_ne!(child.await.unwrap(), root);
        }
        trigger.await.unwrap();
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

        assert_eq!(context.shared.workers.state.lock().active, 0);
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
fn test_closed_registry_skips_dedicated_factories() {
    Runner::new(config()).start(|context| async move {
        // Leave supervision open so rejection must come from worker registration.
        context.shared.workers.close();

        for execution in [Execution::Dedicated, Execution::Shared(true)] {
            let mut rejected = context.child("rejected");
            rejected.execution = execution;
            let handle = rejected.spawn(|_| -> Ready<()> {
                panic!("a closed registry must not invoke its factory");
            });

            assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        }

        assert_eq!(context.shared.workers.state.lock().active, 0);
    });
}

#[test]
fn test_closed_runner_rejects_dedicated_payload_without_invoking_closure() {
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
fn test_reservation_before_close_remains_counted_until_release() {
    let registry = Arc::new(Workers::default());
    let worker_registry = registry.clone();
    let (reserved, reservation) = mpsc::channel();
    let (release, released) = mpsc::channel();

    let worker = thread::spawn(move || {
        let active = worker_registry.reserve().unwrap();
        reserved.send(()).unwrap();
        released.recv_timeout(TEST_TIMEOUT).unwrap();
        drop(active);
    });

    // Close only after the worker owns a lease. Closure rejects new reservations
    // while retaining responsibility for this worker.
    reservation.recv_timeout(TEST_TIMEOUT).unwrap();
    registry.close();
    assert_eq!(registry.state.lock().active, 1);
    assert!(registry.reserve().is_none());

    let waiting_registry = registry.clone();
    let (finished, completion) = mpsc::channel();
    let waiter = thread::spawn(move || {
        waiting_registry.wait();
        finished.send(()).unwrap();
    });

    assert!(matches!(
        completion.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));

    // Releasing the last lease permits the registry wait to finish.
    release.send(()).unwrap();
    completion.recv_timeout(TEST_TIMEOUT).unwrap();
    worker.join().unwrap();
    waiter.join().unwrap();

    assert_eq!(registry.state.lock().active, 0);
}

#[test]
fn test_closure_before_reservation_rejects_without_tracking() {
    let registry = Arc::new(Workers::default());
    registry.close();
    let worker_registry = registry.clone();
    thread::spawn(move || assert!(worker_registry.reserve().is_none()))
        .join()
        .unwrap();

    assert_eq!(registry.state.lock().active, 0);
    registry.wait();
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
fn test_dedicated_reservation_covers_factory_construction_through_shutdown() {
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

                let registry = context.shared.workers.clone();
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
                metadata.send((registry, publisher)).unwrap();
            });
        });

        // Worker registration is closed while the foreign factory remains blocked.
        let (registry, publisher) = received.recv_timeout(TEST_TIMEOUT).unwrap();
        closed.recv_timeout(TEST_TIMEOUT).unwrap();
        assert!(registry.state.lock().closed);
        assert_eq!(registry.state.lock().active, 1);
        assert!(!runner.is_finished());
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        // The lease covers construction through rejected publication and disposal.
        release.send(()).unwrap();
        let handle = publisher.join().unwrap();
        runner.join().unwrap();

        assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        assert_eq!(registry.state.lock().active, 0);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(!polled.load(Ordering::Relaxed));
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
                let registry = context.shared.workers.clone();
                let mut child = context.child("panicking_factory");
                child.execution = execution;
                let label = Label::task(child.name.clone(), execution);
                let metrics = &context.shared.metrics;
                let running = metrics.tasks_running.get_or_create(&label).clone();
                let spawned = metrics.tasks_spawned.get_or_create(&label).clone();
                let factory_running = running.clone();

                let result = catch_unwind(AssertUnwindSafe(|| {
                    child.spawn(move |_| -> Ready<()> {
                        // Dedicated factories retain their reservation without holding its lock.
                        let reserved = usize::from(matches!(
                            execution,
                            Execution::Dedicated | Execution::Shared(true)
                        ));
                        assert_eq!(registry.state.lock().active, reserved);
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
                assert_eq!(context.shared.workers.state.lock().active, 0);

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
fn test_dedicated_completion_cancels_local_and_remote_descendants() {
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
                    let local = context.child("local").spawn(|_| pending::<()>());
                    let remote = context
                        .child("remote")
                        .dedicated()
                        .spawn(|_| pending::<()>());
                    [local, remote]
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
fn test_completed_workers_release_tracking_before_subsequent_launches() {
    Runner::new(config()).start(|context| async move {
        for _ in 0..8 {
            context
                .child("finished")
                .shared(true)
                .spawn(|_| async {})
                .await
                .unwrap();

            // Handle completion can precede worker cleanup. Wait for the lease
            // to retire before checking another launch for accumulated tracking.
            poll_fn(|cx| {
                if context.shared.workers.state.lock().active == 0 {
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
                if context.shared.workers.state.lock().active == 0 {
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
    for panic_on_drop in [false, true] {
        Runner::new(config()).start(|context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let payload = RejectedPayload {
                workers: context.shared.workers.clone(),
                drops: drops.clone(),
                panic_on_drop,
            };
            let _fault = inject_worker_fault(&context.shared.workers, WorkerFault::Launch);
            let result = catch_unwind(AssertUnwindSafe(|| {
                drop(
                    context
                        .child("failed_launch")
                        .shared(true)
                        .spawn(move |_| payload),
                );
            }));

            assert!(result.is_err());
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(context.shared.workers.state.lock().active, 0);
        });
    }
}

#[test]
fn test_launch_failure_destroys_reentrant_payload_after_unlocking_registry() {
    /// Retry worker creation from a rejected capture's destructor.
    struct ReentrantDrop {
        /// Context consumed by the nested spawn.
        context: Option<Context>,
        /// Number of rejected captures destroyed.
        drops: Arc<AtomicUsize>,
    }

    impl Drop for ReentrantDrop {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            self.context
                .take()
                .unwrap()
                .shared(true)
                .spawn(|_| async {});
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let observed = drops.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config()).start(move |context| async move {
            let payload = ReentrantDrop {
                context: Some(context.child("reentrant")),
                drops,
            };
            let _fault = inject_worker_fault(&context.shared.workers, WorkerFault::Launch);
            context
                .child("failed_launch")
                .shared(true)
                .spawn(move |_| async move {
                    let _payload = payload;
                });
        });
    }));

    let panic = result.expect_err("thread creation failure must panic in its caller");
    assert!(extract_panic_message(&*panic).contains("failed to spawn thread"));
    assert_eq!(observed.load(Ordering::SeqCst), 1);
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
                    let _fault = inject_worker_fault(&context.shared.workers, WorkerFault::Launch);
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
    for blocking in [false, true] {
        for catch in [false, true] {
            let result = catch_unwind(AssertUnwindSafe(|| {
                Runner::new(config().with_catch_panics(catch)).start(|context| async move {
                    let _fault = inject_worker_fault(&context.shared.workers, WorkerFault::Startup);
                    let worker = context.child("failed_worker");
                    let worker = if blocking {
                        worker.shared(true)
                    } else {
                        worker.dedicated()
                    };
                    let failed = worker.spawn(|_| async {});

                    assert!(matches!(failed.await, Err(Error::Closed)));
                    if !catch {
                        // Keep the root active until it observes the worker failure.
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
}

#[test]
fn test_startup_failure_survives_rejected_payload_destructor_panic() {
    let drops = Arc::new(AtomicUsize::new(0));
    let observed = drops.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config().with_catch_panics(false)).start(|context| async move {
            let payload = RejectedPayload {
                workers: context.shared.workers.clone(),
                drops,
                panic_on_drop: true,
            };
            let _fault = inject_worker_fault(&context.shared.workers, WorkerFault::Startup);
            drop(
                context
                    .child("failed_launch")
                    .shared(true)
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
        "dedicated",
        "dedicated_caught",
        "blocking",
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

        // One worker, so no thief can steal the task and poll it before
        // shutdown.
        Runner::new(config().with_catch_panics(catch)).start(|context| async move {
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
            let handles = Runner::new(config().with_worker_threads(workers)).start(|context| {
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
            metadata.send(context.shared.workers.clone()).unwrap();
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

    // Destruction has started, but shutdown still owes this worker's lease.
    let registry = received.recv_timeout(TEST_TIMEOUT).unwrap();
    entering.recv_timeout(TEST_TIMEOUT).unwrap();
    assert!(registry.state.lock().closed);
    assert_eq!(registry.state.lock().active, 1);
    assert!(!runner.is_finished());

    release.send(()).unwrap();
    runner.join().unwrap();

    assert_eq!(registry.state.lock().active, 0);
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

    for root_fails in [false, true] {
        let (metadata, received) = mpsc::channel();
        let (publishing, publication) = mpsc::channel();
        let (release, released) = mpsc::channel();

        let runner = thread::spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                Runner::new(config().with_catch_panics(false)).start(move |context| {
                    let registry = context.shared.workers.clone();
                    let active = registry.reserve().unwrap();
                    let panicker = context.shared.panicker.clone();
                    let (dropped, root_dropped) = mpsc::channel();
                    let publisher = thread::spawn(move || {
                        // Root destruction ends execution. Shutdown still waits
                        // for this publisher to release its worker responsibility.
                        root_dropped.recv_timeout(TEST_TIMEOUT).unwrap();
                        publishing.send(()).unwrap();
                        released.recv_timeout(TEST_TIMEOUT).unwrap();
                        panicker.notify(Box::new("delayed worker failure"));
                        drop(active);
                    });
                    metadata.send((registry, publisher)).unwrap();

                    RootWithLatePublisher {
                        dropped: Some(dropped),
                        fail: root_fails,
                    }
                })
            }));

            result.map_err(|panic| extract_panic_message(&*panic))
        });

        // The root is finished, but its runner must wait for the late publisher.
        let (registry, publisher) = received.recv_timeout(TEST_TIMEOUT).unwrap();
        publication.recv_timeout(TEST_TIMEOUT).unwrap();
        assert_eq!(registry.state.lock().active, 1);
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
        assert_eq!(registry.state.lock().active, 0);
    }
}

#[test]
fn test_worker_releases_storage_and_durable_io_before_tracking_ends() {
    let cfg = config();
    let directory = cfg.storage_directory().clone();
    let (released, after_release) = mpsc::channel();
    let (finish, finished) = mpsc::channel();

    let (shared, registry, _fault) = Runner::new(cfg).start(|context| async move {
        let shared = Arc::downgrade(&context.shared);
        let registry = context.shared.workers.clone();
        let fault = inject_worker_fault(
            &registry,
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
        (shared, registry, fault)
    });

    // Tracking reached zero while thread-entry locals are deliberately held alive.
    after_release.recv_timeout(TEST_TIMEOUT).unwrap();
    assert_eq!(registry.state.lock().active, 0);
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
    let waited = Runner::new(config().with_worker_threads(1)).start(|context| {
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
                    Role::Dedicated,
                    Parker::new(),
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

/// Tasks spread across the workers and complete.
///
/// With one worker every task runs on the root's thread. With more, the root's
/// second spawn takes its first back and pushes both into the global queue,
/// and its later spawns go there too, so other workers take every task while
/// the root holds worker zero.
#[test]
fn test_tasks_spread_across_workers_and_complete() {
    for count in [1, 2, 4] {
        let borrowed = Rc::new(Cell::new(0));
        let state = &borrowed;
        let cfg = config().with_worker_threads(count);
        assert_eq!(cfg.worker_threads(), count);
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

            // Other workers take every task from the global queue while the
            // root holds worker zero.
            if count > 1 {
                let deadline = Instant::now() + TEST_TIMEOUT;

                while started.load(Ordering::SeqCst) < count * 3 {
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
                assert!(ids.iter().all(|id| *id != root), "tasks must spread");
            }

            state.set(1);
        });

        assert_eq!(borrowed.get(), 1);
        assert!(Local::current().is_none());
    }
}

/// A wake of an idle task queues it on the waker's worker, so a pair started on
/// two workers converges onto the first waker's worker and stays there.
///
/// The other worker parks first, and a lone queued runnable kicks no parked
/// worker. Should that worker wake and look anyway, it cannot take either end
/// of the pair while a wake queues it alone.
#[test]
fn test_chatty_pair_converges_onto_one_worker() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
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

        // Worker one parks after its last look, which could otherwise steal a
        // lone queued end of the pair, such as the requester, which is
        // stealable while its spawn keeps it alone here.
        spin_until(|| is_waiting(&pool, 1), "worker one never parked");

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
            Runner::new(config().with_worker_threads(4)).start(|context| async move {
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

/// A pool whose third worker fails to launch or to start fails the runner
/// without building its root, releases the shared services and the workers
/// that started, and leaves no task cell and a clean idle state.
#[test]
fn test_partial_startup_failure_releases_all_workers() {
    for launch in [false, true] {
        for catch in [false, true] {
            POOL_FAIL_AT.set(Some((2, launch)));
            let called = Cell::new(false);
            let result = catch_unwind(AssertUnwindSafe(|| {
                Runner::new(config().with_worker_threads(4).with_catch_panics(catch)).start(|_| {
                    called.set(true);
                    async {}
                });
            }));
            let panic = result.expect_err("partial pool startup must fail");
            assert!(extract_panic_message(&*panic).contains("injected"));
            assert!(!called.get());
            assert!(POOL_SHARED.with(|slot| slot.borrow().upgrade().is_none()));
            assert!(Local::current().is_none());
            check_pool(POOL_KEPT.with(RefCell::take).expect("a pool must be kept"));
        }
    }
}

/// Network and storage operations work from a worker other than worker zero. A
/// client on worker one pings a server task, stores the echo in a blob, and
/// reads it back.
#[test]
fn test_network_and_storage_on_multiple_workers() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_worker_threads(2).with_catch_panics(catch)).start(
                |context| async move {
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
                },
            );
        }));
        assert_eq!(result.is_err(), !catch);
        kept.check();
    }
}

/// Shutdown completes the writes that tasks dropped while they were still
/// queued behind a one-slot ring, on the ring of each worker, so a second
/// runner reads back every byte. The root issues the first writer's writes on
/// worker zero's ring itself, since a spawned task could be stolen, and sends
/// the others to worker one.
#[test]
fn test_shutdown_drains_queued_writes_on_every_ring() {
    /// Open the blob of `actor` and register eight one-byte writes to it,
    /// dropping each after its first poll.
    async fn issue(context: Context, actor: u8) {
        let (blob, _) = context.open("retained", &[actor]).await.unwrap();
        for offset in 0..8 {
            let write = blob.write_at(offset, vec![actor + 1], WriteOptions::default());
            let mut write = pin!(write);

            // Dropping a registered write retains its kernel work,
            // including submissions queued behind the single slot.
            let _ = futures::poll!(&mut write);
        }
    }

    let cfg = config()
        .with_worker_threads(2)
        .with_ring_size(1)
        .with_storage_queue_depth(1);
    Runner::new(cfg.clone()).start(|context| async move {
        issue(context.child("writer"), 0).await;
        for actor in 1_u8..4 {
            let writer = context.child("writer");
            let _ = spawn_elsewhere(&context, async move {
                issue(writer, actor).await;
                pending::<()>().await;
            });
        }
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
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(config().with_worker_threads(2).with_catch_panics(true)).start(
            |context| async move {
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
            },
        );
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
        Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
    let sender = Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
        Runner::new(config().with_worker_threads(workers)).start(|context| async move {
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
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        let (socket, mut peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let (move_task, moved) = oneshot::channel::<()>();
        let (moved_polled, polled_there) = oneshot::channel::<()>();
        let (report_polls, polls_done) = oneshot::channel::<()>();

        // The task registers here, on worker zero, then waits for a wake. It
        // is spawned and first polled while worker one is parked, so as its
        // worker's lone runnable it kicks no worker that could steal it.
        every_worker_waits(&pool).await;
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
            moved_polled.send(()).unwrap();
            report_polls.send(()).unwrap();
            let received = recv.await.unwrap();
            (registered, polled, received)
        });

        reschedule().await;

        // The waker wakes the task on worker one only once this worker is
        // parked, then waits idle until that worker has polled it, so no
        // other worker can steal it.
        let (waker, other) = spawn_elsewhere(&context, async move {
            spin_until(|| is_waiting(&pool, 0), "worker zero never parked");
            move_task.send(()).unwrap();
            polled_there.await.unwrap();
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
/// another worker is parked and could take it from the global queue.
///
/// Every other worker is parked when the wake happens, and a lone queued
/// runnable kicks none, so the task waits there for the waker's poll. A worker
/// that woke and looked anyway could not steal it, since a wake queued it
/// alone.
#[test]
fn test_wake_on_a_pool_worker_keeps_the_task_there() {
    Runner::new(config().with_worker_threads(3)).start(|context| async move {
        let pool = context.shared.pool.clone();
        every_worker_waits(&pool).await;
        let (wake, woken) = oneshot::channel::<()>();
        let (completed, completion) = oneshot::channel();
        let polled_on = Arc::new(Mutex::new(None));

        // The sleeper waits on worker zero until the wake.
        let sleeper = context.child("sleeper").spawn({
            let polled_on = polled_on.clone();
            move |_| async move {
                woken.await.unwrap();
                *polled_on.lock() = Some(thread::current().id());
                completed.send(()).unwrap();
            }
        });

        reschedule().await;

        // The waker runs on another worker, waits until both others park,
        // wakes the sleeper, and keeps its worker busy while they stay parked.
        let (waker, waker_thread) = spawn_elsewhere(&context, async move {
            spin_until(
                || (0..3).filter(|&index| is_waiting(&pool, index)).count() == 2,
                "the other workers never parked",
            );
            wake.send(()).unwrap();
            let until = Instant::now() + Duration::from_millis(100);

            while Instant::now() < until {
                std::hint::spin_loop();
            }

            // Keep the root asleep until the sleeper has run, so finishing
            // this task cannot wake a thief before its next local poll.
            completion.await.unwrap();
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
            Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
        .with_worker_threads(2)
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
        .with_worker_threads(1)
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
    let cfg = config().with_worker_threads(2).with_idle_spinner(spinner);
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
        for interval in [config().global_queue_interval(), 4] {
            let cfg = config().with_global_queue_interval(interval);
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

/// A busy worker takes from the global queue at least every configured
/// interval. A task queued there just after one take runs after at most the
/// interval's other polls, none of them at 1. The chain's polls spawn threads,
/// so they are long enough for pacing to bring the looks forward, but never
/// closer than every other poll.
#[test]
fn test_busy_worker_checks_the_global_queue_every_interval() {
    /// Tasks in the chain of foreign spawns.
    const CHAIN: usize = 8;
    for interval in [1, 2, 4, config().global_queue_interval()] {
        Runner::new(config().with_global_queue_interval(interval)).start(|context| async move {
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
            // one is queued while its predecessor polls, so it waits at most
            // one interval, and at least the shortest paced countdown. The
            // runner's metrics task sleeps for ten seconds after its first
            // poll, so it takes none of those polls.
            assert_eq!(records.len(), CHAIN);
            let shortest = interval.min(MIN_SPAN) as usize - 1;
            for pair in records.windows(2) {
                let waited = pair[1] - pair[0];
                assert!(
                    (shortest..interval as usize).contains(&waited),
                    "interval {interval}: waited {waited}"
                );
            }
        });
    }
}

/// A busy worker whose polls are long looks at the global queue sooner than
/// the interval. Each poll of the yielder spins for a millisecond, so once two
/// readings have timed its polls, a forced look comes every [`MIN_SPAN`] picks,
/// and each task of a chain of foreign spawns, queued while its predecessor
/// polls, waits for at most that many of the yielder's polls.
#[test]
fn test_long_polls_bring_the_global_look_forward() {
    /// Tasks in the chain of foreign spawns.
    const CHAIN: usize = 6;
    /// How long each poll of the yielder runs.
    const POLL: Duration = Duration::from_millis(1);
    Runner::new(config()).start(|context| async move {
        let polls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let yielder = context.child("yielder").spawn({
            let polls = polls.clone();
            let stop = stop.clone();
            move |_| async move {
                while !stop.load(Ordering::Relaxed) {
                    let end = Instant::now() + POLL;
                    while Instant::now() < end {
                        std::hint::spin_loop();
                    }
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

        // The first reading only starts the measurement, so the first two
        // tasks can wait up to an interval each. The second reading has timed
        // the yielder's polls.
        assert_eq!(records.len(), CHAIN);
        for (index, pair) in records.windows(2).enumerate().skip(1) {
            let waited = pair[1] - pair[0];
            assert!(
                waited <= MIN_SPAN as usize,
                "task {} waited {waited} polls",
                index + 1
            );
        }
    });
}

/// An idle wait does not read as long polls. A worker of short polls that
/// waits idle for far longer than an interval of them keeps its countdown at
/// the interval when work resumes, rather than looking at the global queue
/// every other pick until the pace recovers.
///
/// Each round runs a chain of foreign spawns beside a yielder after an idle
/// wait. The first task of the chain is taken by the first reading after the
/// wait, and the second waits for the countdown that reading leaves. A wait
/// read as polls would cut it to one. A host that preempts the worker can cut
/// a round's span the same way, so most rounds, not all, must keep it.
#[test]
fn test_idle_wait_does_not_pace_the_global_look() {
    /// Tasks in each chain of foreign spawns. Those after the second let a
    /// span cut by the host recover before the next wait.
    const CHAIN: usize = 4;
    /// Rounds after an idle wait.
    const ROUNDS: usize = 5;
    let interval = config().global_queue_interval();
    Runner::new(config()).start(|context| async move {
        let mut gaps = Vec::new();
        for round in 0..=ROUNDS {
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
            let records = chain_quick_foreign_spawns(context.child("chain"), polls, CHAIN).await;
            stop.store(true, Ordering::Relaxed);
            yielder.await.unwrap();
            if round > 0 {
                gaps.push(records[1] - records[0]);
            }

            // Each round leaves a reading behind. The worker then waits idle
            // for as long as twenty intervals of polls a millisecond long
            // would take.
            context.sleep(Duration::from_millis(20)).await;
        }

        // A kept countdown waits out the other polls of a whole interval, or of
        // several if the helper spawned the second task late. A cut one waits
        // out fewer, unless the helper was later still.
        let kept = gaps
            .iter()
            .filter(|&&waited| waited >= interval as usize - 1);
        assert!(
            kept.count() > ROUNDS / 2,
            "interval {interval}: waited {gaps:?}"
        );
    });
}

/// A stream of foreign wakes reaches workers that each poll one long-running
/// requeuer. A paced take behind a lone runnable moves only the runnable it
/// polls next, but the take after it moves a share, so a burst drains in a
/// few of the requeuers' polls rather than one wake per forced look: the k-th
/// wake waits a bounded number of polls longer than the first wake its worker
/// runs, not about k.
///
/// Each wake's wait counts the polls of the requeuer on the worker that runs
/// it, from just before its own send. A host that preempts a worker or the
/// sending thread stops that count with it, so it cannot stretch the wait. A
/// worker that the warm-up left unpaced starts late, but drains what it takes
/// as fast, so the bound applies to the waits beyond each worker's first. A
/// wake can still land behind a share taken before a preemption, so all but
/// an eighth of the wakes, not all, must meet the bound.
#[test]
fn test_burst_behind_lone_long_pollers_waits_a_bounded_time() {
    /// Idle tasks that the burst of foreign wakes resumes.
    const WAITERS: usize = 64;
    /// Foreign spawns that pace both workers before the burst.
    const WARMUP: usize = 100;
    /// How long each poll of a requeuer runs.
    const POLL: Duration = Duration::from_micros(300);
    /// The most polls of its worker's requeuer a wake of the burst may wait
    /// beyond the shortest wait on that worker. Taking one wake per forced look
    /// would let the last on each worker wait about half of [`WAITERS`] more.
    const BOUND: usize = 16;

    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        // Idle tasks waiting for a wake from outside the pool, all polled to
        // pending before the requeuers start.
        // Each requeuer's polls, by the thread of the worker it runs on.
        let polls = Arc::new(Mutex::new(HashMap::<ThreadId, usize>::new()));
        let pending = Arc::new(AtomicUsize::new(0));
        let lags = Arc::new(Mutex::new(Vec::new()));
        let mut senders = Vec::new();
        let mut waiters = Vec::new();
        for _ in 0..WAITERS {
            let (sender, receiver) = oneshot::channel::<HashMap<ThreadId, usize>>();
            senders.push(sender);
            let lags = lags.clone();
            let polls = polls.clone();
            let pending = pending.clone();
            waiters.push(context.child("waiter").spawn(move |_| async move {
                pending.fetch_add(1, Ordering::Relaxed);
                let before = receiver.await.unwrap();
                let worker = thread::current().id();
                let now = polls.lock().get(&worker).copied().unwrap_or(0);
                let lag = now - before.get(&worker).copied().unwrap_or(0);
                lags.lock().push((worker, lag));
            }));
        }
        while pending.load(Ordering::Relaxed) < WAITERS {
            reschedule().await;
        }

        // One requeuer on worker one, started from outside, and one on this
        // worker, each spinning through every poll.
        async fn requeuer(polls: Arc<Mutex<HashMap<ThreadId, usize>>>, stop: Arc<AtomicBool>) {
            while !stop.load(Ordering::Relaxed) {
                let end = Instant::now() + POLL;
                while Instant::now() < end {
                    std::hint::spin_loop();
                }
                *polls.lock().entry(thread::current().id()).or_default() += 1;
                reschedule().await;
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (other, _) = spawn_elsewhere(&context, requeuer(polls.clone(), stop.clone()));
        let local = context.child("requeuer").spawn({
            let polls = polls.clone();
            let stop = stop.clone();
            move |_| requeuer(polls, stop)
        });

        // A stream of foreign spawns gives both workers readings of their long
        // polls, so their forced looks are paced before the burst.
        let warmup = context.child("warmup");
        let handles = thread::spawn(move || {
            (0..WARMUP)
                .map(|_| {
                    thread::sleep(Duration::from_micros(500));
                    warmup.child("foreign").spawn(|_| async {})
                })
                .collect::<Vec<_>>()
        })
        .join()
        .unwrap();
        for handle in handles {
            handle.await.unwrap();
        }

        thread::spawn(move || {
            for sender in senders {
                sender.send(polls.lock().clone()).unwrap();
            }
        })
        .join()
        .unwrap();
        for waiter in waiters {
            waiter.await.unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        other.await.unwrap();
        local.await.unwrap();

        let lags = lags.lock().clone();
        assert_eq!(lags.len(), WAITERS);
        let mut first = HashMap::new();
        for &(worker, lag) in &lags {
            let least = first.entry(worker).or_insert(lag);
            *least = lag.min(*least);
        }
        let late = lags
            .iter()
            .filter(|(worker, lag)| lag - first[worker] > BOUND)
            .count();
        assert!(
            late <= WAITERS / 8,
            "{late} wakes of the burst waited over {BOUND} polls of their worker's requeuer \
             longer than its first: {lags:?}"
        );
    });
}

/// A busy worker whose polls are short keeps the configured interval. After a
/// first chain of foreign spawns has given it readings, each task of a second
/// chain waits for about an interval of the yielder's polls. A host that
/// preempts the worker reads as a long poll and cuts the next few gaps, until
/// short polls have doubled the span back, so half the gaps, not all, must
/// keep the interval.
#[test]
fn test_short_polls_keep_the_global_look_at_the_interval() {
    /// Tasks in each chain of foreign spawns.
    const CHAIN: usize = 13;
    let interval = config().global_queue_interval();
    Runner::new(config()).start(|context| async move {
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
        let mut records = Vec::new();
        for _ in 0..2 {
            records =
                chain_quick_foreign_spawns(context.child("chain"), polls.clone(), CHAIN).await;
        }
        stop.store(true, Ordering::Relaxed);
        yielder.await.unwrap();

        // A kept gap waits out the other polls of a whole interval, or of
        // several if the helper spawned the next task late. Paced looks would
        // come every few polls.
        assert_eq!(records.len(), CHAIN);
        let gaps: Vec<usize> = records.windows(2).map(|pair| pair[1] - pair[0]).collect();
        let kept = gaps
            .iter()
            .filter(|&&waited| waited >= interval as usize - 1);
        assert!(
            kept.count() >= gaps.len() / 2,
            "interval {interval}: waited {gaps:?}"
        );
    });
}

/// Callbacks that take twice [`BATCH_TIME`] every turn shrink the batch of a
/// task that requeues itself after short polls to one poll, since the batch's
/// time cannot tell those callbacks from its polls, and the batch grows back to
/// [`BATCH_SIZE`] once the callbacks are short again.
#[test]
fn test_slow_callbacks_shrink_the_batch_until_they_end() {
    /// Turns measured in each phase, after as many that let the size settle.
    const TURNS: usize = 20;

    /// A waker whose destruction, in a callback batch, spins for twice
    /// `BATCH_TIME`.
    struct Slow;

    // The destructor is the slow callback, which Waker::noop cannot model.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for Slow {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for Slow {
        fn drop(&mut self) {
            let began = Instant::now();

            while began.elapsed() < 2 * BATCH_TIME {
                std::hint::spin_loop();
            }
        }
    }

    Runner::new(config()).start(|context| async move {
        let requeuer = context.child("requeuer").spawn(|_| async move {
            // The longest run of polls that share one service time, over the
            // measured turns with slow callbacks and then without.
            let mut longest = [0; 2];

            for (phase, slow) in [true, false].into_iter().enumerate() {
                let (mut turn, mut run, mut turns) = (None, 0, 0);

                while turns < 2 * TURNS {
                    let current = timers::tests::turn();

                    if current == turn {
                        run += 1;
                    } else {
                        (turn, run) = (current, 1);
                        turns += 1;

                        // The first poll of a turn queues a slow callback,
                        // which runs before the turn's pass.
                        if slow {
                            let waker = Waker::from(Arc::new(Slow));
                            Local::current().unwrap().borrow_mut().defer_drop(waker);
                        }
                    }

                    if turns > TURNS {
                        longest[phase] = longest[phase].max(run);
                    }

                    reschedule().await;
                }
            }

            longest
        });

        let [slow, fast] = requeuer.await.unwrap();
        assert_eq!(slow, 1, "longest batch beside slow callbacks");
        assert_eq!(fast, BATCH_SIZE, "longest batch once they ended");
    });
}

/// Run a batch on `batches` that makes `polled` polls, or its limit if that is
/// fewer, with `deadline` as the worker's next deadline, followed by a pass
/// `took` after the latest one, at `at`.
fn run_batch(
    batches: &mut Batches,
    at: &mut Instant,
    polled: usize,
    took: Duration,
    deadline: Option<Instant>,
) {
    let limit = batches.limit(|| deadline);
    batches.end(polled.min(limit), limit);
    *at += took;
    batches.pass(*at);
}

/// A batch that polls its full size sets the next one's so that a turn lasts
/// about [`BATCH_TIME`]: it shrinks at once, grows at most twofold, and stays
/// between one poll and [`BATCH_SIZE`]. A batch that ends before its limit, or
/// the first after an idle wait, changes nothing.
#[test]
fn test_batches_pace_full_batches_by_time() {
    /// Time each long poll takes.
    const POLL: Duration = Duration::from_micros(100);

    let mut batches = Batches::new();
    let mut at = Instant::now();
    batches.pass(at);

    // Short polls keep full batches.
    let short = Duration::from_micros(1);
    run_batch(
        &mut batches,
        &mut at,
        usize::MAX,
        BATCH_SIZE as u32 * short,
        None,
    );
    assert_eq!(batches.size, BATCH_SIZE);

    // A full batch of long polls shrinks the size at once to those that fit.
    run_batch(
        &mut batches,
        &mut at,
        usize::MAX,
        BATCH_SIZE as u32 * POLL,
        None,
    );
    let paced = (BATCH_TIME.as_micros() / POLL.as_micros()) as usize;
    assert_eq!(batches.size, paced);

    // A batch that ends before its limit, however long it took, and the first
    // batch after an idle wait leave the size.
    run_batch(&mut batches, &mut at, 2, 100 * POLL, None);
    assert_eq!(batches.size, paced);
    batches.rest();
    run_batch(&mut batches, &mut at, usize::MAX, 100 * POLL, None);
    assert_eq!(batches.size, paced);

    // Polls far longer than the target leave one poll.
    run_batch(&mut batches, &mut at, usize::MAX, 100 * POLL, None);
    assert_eq!(batches.size, 1);

    // Short polls grow the size at most twofold per full batch, up to the
    // maximum.
    for size in [2, 4, 8, 16, 32, 64, 64] {
        run_batch(&mut batches, &mut at, usize::MAX, short, None);
        assert_eq!(batches.size, size);
    }
}

/// A deadline caps a batch at the polls that fit before it after the latest
/// pass, at the time per poll of the latest timed batch, once a batch has been
/// timed. A batch that the cap ends is timed too: it shrinks the size when its
/// polls turned long, so a worker whose every batch a deadline caps does not
/// keep a size that long polls stretch over milliseconds, but it never grows
/// the size.
#[test]
fn test_batches_cap_at_the_next_deadline() {
    let mut batches = Batches::new();
    let mut at = Instant::now();
    batches.pass(at);

    // Before any batch is timed, a near deadline leaves the paced size.
    let us = Duration::from_micros(1);
    assert_eq!(batches.limit(|| Some(at + us)), BATCH_SIZE);

    // After a full batch of 1 us polls, a deadline 10 us after the pass fits
    // 10 polls. One at the pass, or beyond the batch, leaves the size.
    run_batch(
        &mut batches,
        &mut at,
        usize::MAX,
        BATCH_SIZE as u32 * us,
        None,
    );
    assert_eq!(batches.size, BATCH_SIZE);
    assert_eq!(batches.limit(|| Some(at + 10 * us)), 10);
    assert_eq!(batches.limit(|| Some(at)), BATCH_SIZE);
    assert_eq!(batches.limit(|| Some(at + 1000 * us)), BATCH_SIZE);

    // The polls turn long in a batch that the cap ends: its 10 polls of
    // 500 us shrink the size to one.
    let deadline = at + 10 * us;
    run_batch(
        &mut batches,
        &mut at,
        usize::MAX,
        10 * 500 * us,
        Some(deadline),
    );
    assert_eq!(batches.size, 1);
    assert_eq!(batches.limit(|| Some(at + 2000 * us)), 1);

    // Once full batches of short polls have grown the size again, a batch the
    // cap ends early never grows it, however short its polls.
    run_batch(&mut batches, &mut at, usize::MAX, us, None);
    run_batch(&mut batches, &mut at, usize::MAX, us, None);
    assert_eq!(batches.size, 4);
    let deadline = at + us;
    run_batch(
        &mut batches,
        &mut at,
        usize::MAX,
        Duration::from_nanos(2),
        Some(deadline),
    );
    assert_eq!(batches.timed.0, 2);
    assert_eq!(batches.size, 4);

    // After an idle wait, the batch is neither capped nor timed.
    batches.rest();
    assert_eq!(batches.limit(|| Some(at + us)), 4);
}

/// A task that sleeps again right after each wake, for a period of two paced
/// turns, beside a task that requeues itself after short polls, wakes within
/// a few of those polls of each deadline. Its sleep comes due within a batch,
/// and the batch ends at the deadline rather than at its paced size. Otherwise
/// each deadline would fall just after a pass, a few polls after the one that
/// fired the previous sleep, and every wake would wait a whole batch, about
/// `BATCH_TIME / POLL` polls.
///
/// Lateness is counted in the requeuing task's polls that start at or after
/// the deadline before the wake, not in time, so a slow or preempted host,
/// which stretches the polls and the batch alike, leaves the count alone.
#[test]
fn test_periodic_sleep_ends_the_batch_at_its_deadline() {
    /// Time each poll of the requeuing task spins.
    const POLL: Duration = Duration::from_micros(20);

    /// Sleeps measured, after as many that let the batch size settle.
    const SLEEPS: usize = 40;

    Runner::new(config()).start(|context| async move {
        // When each poll of the requeuing task started, in order, since the
        // only worker runs it and the sleeper alike.
        let starts = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let spinner = context.child("spinner").spawn({
            let (starts, stop) = (starts.clone(), stop.clone());
            move |_| async move {
                while !stop.load(Ordering::Relaxed) {
                    let began = Instant::now();
                    starts.lock().push(began);

                    while began.elapsed() < POLL {
                        std::hint::spin_loop();
                    }

                    reschedule().await;
                }
            }
        });

        let period = 2 * BATCH_TIME;
        let sleeper = context.child("sleeper").spawn({
            let starts = starts.clone();
            move |context| async move {
                let mut late = Vec::new();

                for _ in 0..2 * SLEEPS {
                    let deadline = Instant::now() + period;
                    context.sleep(period).await;
                    let starts = starts.lock();
                    let before = starts.partition_point(|start| *start < deadline);
                    late.push(starts.len() - before);
                }

                late
            }
        });

        let mut late = sleeper.await.unwrap().split_off(SLEEPS);
        stop.store(true, Ordering::Relaxed);
        spinner.await.unwrap();

        // Behind a whole batch, the median would be about 25 polls.
        late.sort_unstable();
        let median = late[SLEEPS / 2];
        assert!(median <= 6, "median lateness of {median} polls");
    });
}

/// A storm of sleeps due at once beside a task whose every poll outlasts the
/// backlog slice. Each expiry pass fires one budget, about one group's worth,
/// and each group completes its other sleeps early once woken. While the storm
/// drains, each pass leaves sleeps behind, so the slice ends each batch after
/// one long poll and every group after the first waits for about one of them,
/// not a paced batch. Once the storm has drained, a pass that reaches every
/// due deadline clears the backlog, possibly after a few more sliced passes
/// while a stale bucket bound stays early, and the long polls get paced
/// batches again.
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
        // A task that requeues itself after polling for twice the slice. It
        // measures the longest run of its polls that share one service time,
        // so no pass came between them, while the storm drains and in the
        // turns that start after it has drained. The storm drains from the
        // first completion of a sleep until no group is left.
        let draining = Arc::new(AtomicBool::new(false));
        let left = Arc::new(AtomicUsize::new(GROUPS));
        let spinner = context.child("spinner").spawn({
            let draining = draining.clone();
            let left = left.clone();
            move |_| async move {
                let (mut turn, mut run, mut drained) = (None, 0, None);
                let (mut storm, mut after, mut measured) = (0, 0, 0);

                while measured < MEASURED {
                    let began = Instant::now();

                    while began.elapsed() < 2 * BACKLOG_SLICE {
                        std::hint::spin_loop();
                    }

                    let current = timers::tests::turn();
                    run = if current == turn { run + 1 } else { 1 };
                    turn = current;

                    if left.load(Ordering::Relaxed) == 0 {
                        if current != *drained.get_or_insert(current) {
                            after = after.max(run);
                            measured += 1;
                        }
                    } else if draining.load(Ordering::Relaxed) {
                        storm = storm.max(run);
                    }

                    reschedule().await;
                }

                (storm, after)
            }
        });

        // Each group registers two budgets of sleeps in one poll on the only
        // worker, all at one deadline, then awaits them in order.
        let deadline = SystemTime::now() + LEAD;
        let groups: Vec<_> = (0..GROUPS)
            .map(|_| {
                let draining = draining.clone();
                let left = left.clone();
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

                    for sleep in sleeps {
                        sleep.await;
                        draining.store(true, Ordering::Relaxed);
                    }

                    left.fetch_sub(1, Ordering::Relaxed);
                })
            })
            .collect();

        for group in groups {
            group.await.unwrap();
        }

        let (storm, after) = spinner.await.unwrap();

        // While the storm drained, the slice ended every batch after one long
        // poll, behind at most one short poll of a group. A paced batch would
        // hold about `BATCH_TIME` of them.
        assert!(
            storm <= 2,
            "longest run of long polls between passes while the storm drained: {storm}"
        );

        // A pass soon after the storm cleared the backlog, so the batches
        // between later passes are paced to about `BATCH_TIME`, not cut to a
        // slice, and no longer.
        let paced = (BATCH_TIME.as_micros() / (2 * BACKLOG_SLICE.as_micros())) as usize;
        assert!(
            (2..=paced).contains(&after),
            "longest run of long polls between passes in {MEASURED} after the storm: {after}"
        );
    });
}

/// A task that requeues itself after polling for twice the backlog slice until
/// `stop`, and returns the longest run of its polls that shared one service
/// time, so no pass came between them, while `draining` was set.
async fn spin_while_draining(draining: Arc<AtomicBool>, stop: Arc<AtomicBool>) -> usize {
    let (mut turn, mut run, mut longest) = (None, 0, 0);

    while !stop.load(Ordering::Relaxed) {
        let began = Instant::now();

        while began.elapsed() < 2 * BACKLOG_SLICE {
            std::hint::spin_loop();
        }

        let current = timers::tests::turn();
        run = if current == turn { run + 1 } else { 1 };
        turn = current;

        if draining.load(Ordering::Relaxed) {
            longest = longest.max(run);
        }

        reschedule().await;
    }

    longest
}

/// A storm of request deadlines due at once beside a task whose every poll
/// outlasts the backlog slice. Each expiry pass times out one budget of
/// requests. While the storm drains, each pass leaves requests behind, so the
/// slice ends each batch after one long poll and each further budget waits for
/// about one of them, not a paced batch. Queued requests time out without the
/// kernel. In-flight ones retire through their cancelled operations' CQEs,
/// which a busy turn reaps up to a budget of.
#[test]
fn test_deadline_backlog_keeps_pace_with_long_polls() {
    /// Requests in the storm, three budgets.
    const REQUESTS: usize = 3 * BUDGET as usize;

    /// Time from the storm's setup to its deadline, by which every request
    /// must have registered, with ample room for a slow host.
    const LEAD: Duration = Duration::from_millis(200);

    /// Most passes before the deadline: one per turn, which pacing holds to
    /// about [`BATCH_TIME`] of long polls, and one more at each end.
    const PASSES: usize = LEAD.as_micros() as usize / BATCH_TIME.as_micros() as usize + 2;

    /// Receives without a deadline registered ahead of the storm. A pass
    /// stages at most [`MAX_FLUSHES`] requests through the one-entry SQ, so
    /// the passes before the deadline stage at most half of them.
    const FILLERS: usize = 2 * PASSES * MAX_FLUSHES;

    // Run the storm with its requests `queued` behind a one-entry SQ, or in
    // flight on a ring of `size`.
    let storm = |queued: bool, size: u32| {
        // With `queued`, the fillers keep the storm's requests queued behind the
        // one-entry SQ, so they time out without the kernel. Otherwise every
        // request reaches the kernel, and each timeout needs a cancellation.
        let (cfg, fillers) = if queued {
            (config().with_ring_size(1), FILLERS)
        } else {
            (config().with_ring_size(size), 0)
        };

        Runner::new(cfg).start(move |context| async move {
            // A task that requeues itself after polling for twice the slice,
            // and measures the longest run of its polls that share one service
            // time while the storm drains.
            let (draining, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
            let spinner = context.child("spinner").spawn({
                let (draining, stop) = (draining.clone(), stop.clone());
                move |_| spin_while_draining(draining, stop)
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
                let draining = draining.clone();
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

                    // The storm drains from the first timeout to the last.
                    for request in requests {
                        assert!(matches!(
                            request.await,
                            Ok(RequestOutput::Recv(Err((_, Error::Timeout))))
                        ));
                        draining.store(true, Ordering::Relaxed);
                    }

                    stop.store(true, Ordering::Relaxed);
                }
            });

            storm.await.unwrap();
            let longest = spinner.await.unwrap();

            // While the storm drained, the slice ended every batch after one
            // long poll, behind at most one short poll of the storm's task.
            assert!(
                longest <= 2,
                "longest run of long polls between passes while the storm (queued: {queued}) drained: {longest}"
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
/// pass must still follow a slice, not a paced batch of long polls.
#[test]
fn test_deadline_backlog_keeps_pace_with_extra_completions() {
    /// Requests in the storm, three budgets.
    const REQUESTS: usize = 3 * BUDGET as usize;

    /// Unrelated receives made ready as the storm begins to time out.
    const EXTRA: usize = 40;

    /// Time from the storm's setup to its deadline.
    const LEAD: Duration = Duration::from_millis(200);

    for size in [128, 1024] {
        Runner::new(config().with_ring_size(size)).start(move |context| async move {
            // A task that requeues itself after polling for twice the slice,
            // and measures the longest run of its polls that share one service
            // time while the storm drains.
            let (draining, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
            let spinner = context.child("spinner").spawn({
                let (draining, stop) = (draining.clone(), stop.clone());
                move |_| spin_while_draining(draining, stop)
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
                let draining = draining.clone();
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

                    // The storm drains from the first timeout until the
                    // unrelated receives complete. Once the first times out,
                    // make the unrelated receives ready.
                    for request in requests {
                        assert!(matches!(
                            request.await,
                            Ok(RequestOutput::Recv(Err((_, Error::Timeout))))
                        ));
                        if !draining.swap(true, Ordering::Relaxed) {
                            for peer in &mut peers {
                                peer.write_all(b"x").unwrap();
                            }
                        }
                    }

                    // The unrelated receives complete with their bytes.
                    for request in extra {
                        assert!(matches!(request.await, Ok(RequestOutput::Recv(Ok(_)))));
                    }

                    stop.store(true, Ordering::Relaxed);
                }
            });

            storm.await.unwrap();
            let longest = spinner.await.unwrap();

            // While the storm drained, the slice ended every batch after one
            // long poll, behind at most one short poll of the storm's task.
            assert!(
                longest <= 2,
                "longest run of long polls between passes while the storm (size: {size}) drained: {longest}"
            );
        });
    }
}

/// A task that completes on a worker other than the one that spawned it leaves
/// the task set there.
///
/// It is spawned and first polled here while worker one is parked, and later
/// woken on worker one only once this worker is parked, by a waker that then
/// waits idle for its final poll. Each time it is its worker's lone runnable
/// and kicks no parked worker, so no other worker can steal it.
#[test]
fn test_task_completing_away_from_its_spawner_retires() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        let tasks = || context.shared.tasks.live();
        every_worker_waits(&pool).await;
        let baseline = tasks();
        let (finish, finished) = oneshot::channel::<()>();
        let (polled, final_poll) = oneshot::channel::<()>();
        let task = context.child("traveller").spawn(|_| async move {
            let spawned_on = thread::current().id();
            finished.await.unwrap();
            polled.send(()).unwrap();
            (spawned_on, thread::current().id())
        });

        reschedule().await;
        assert_eq!(tasks(), baseline + 1);

        let (waker, other) = spawn_elsewhere(&context, {
            let pool = pool.clone();
            async move {
                spin_until(|| is_waiting(&pool, 0), "worker zero never parked");
                finish.send(()).unwrap();
                final_poll.await.unwrap();
            }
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
    Runner::new(config().with_worker_threads(2)).start(|context| {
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
    Runner::new(config().with_worker_threads(2)).start(|context| {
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
        Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
        Runner::new(config().with_worker_threads(workers)).start(|context| async move {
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
        Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
            Runner::new(config().with_worker_threads(2)).start(|context| {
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
        Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
                    .with_worker_threads(workers)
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
            let cfg = config().with_worker_threads(2).with_catch_panics(catch);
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
    let shared = Runner::new(config().with_worker_threads(4)).start(|context| {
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
    Runner::new(config().with_worker_threads(3)).start(|context| {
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

/// A parked worker steals tasks queued behind a long poll.
///
/// The push that leaves two queued wakes it, and it takes half each time it
/// runs dry, so every task but the last runs elsewhere while the poll lasts.
/// Waking exactly two tasks checks the kick's threshold. The worker's look
/// leaves the lone last one, which a wake queued, and parks, so it waits for
/// its owner, which runs it once the poll returns.
#[test]
fn test_tasks_queued_behind_a_long_poll_wake_a_parked_worker_to_steal() {
    for woken in [2, 8] {
        Runner::new(config().with_worker_threads(2)).start(|context| async move {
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

/// Two tasks that work together stay on one worker while their polls are short.
///
/// The first task's poll, on this worker, wakes the second into this worker's
/// run queue, where it is alone, while worker one looks for work before it
/// parks. That look finds the lone runnable, which a wake queued, and leaves
/// it, so this worker polls it once the first poll returns. A look that took it
/// would split the pair. A wake from this worker's own service, as of readers
/// woken by completions on its io_uring ring or by its expired timers, queues
/// the woken task the same way, so the same look leaves a runnable its worker's
/// service woke as well. Worker one is held before its next look until the
/// second task has run, so only the look before its wait could have taken it,
/// however late this worker polls it.
#[test]
fn test_lone_runnable_behind_a_short_poll_stays_with_its_owner() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        let root = thread::current().id();

        // The second task returns pending on its first poll, keeping its waker,
        // and records the thread of its second poll.
        let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let ran_on = Arc::new(Mutex::new(None));
        let second = context.child("recorder").spawn({
            let (waker, ran_on) = (waker.clone(), ran_on.clone());
            let mut polled = false;
            move |_| {
                poll_fn(move |cx| {
                    if !polled {
                        polled = true;
                        *waker.lock() = Some(cx.waker().clone());
                        return Poll::Pending;
                    }

                    *ran_on.lock() = Some(thread::current().id());
                    Poll::Ready(())
                })
            }
        });

        // Once both workers wait, the second task's first poll has returned.
        every_worker_waits(&pool).await;

        // Spawned while this worker queues nothing else, so it runs here.
        let first = context.child("first").spawn({
            let ran_on = ran_on.clone();
            move |context| async move {
                let holding = Arc::new(AtomicBool::new(false));
                let queued = Arc::new(AtomicBool::new(false));
                on_next_park(&pool, 1, ParkPoint::BeforeIdle, {
                    let holding = holding.clone();
                    let queued = queued.clone();
                    move || {
                        holding.store(true, Ordering::SeqCst);
                        spin_until(
                            || queued.load(Ordering::SeqCst),
                            "the first task never queued the second",
                        );
                    }
                });

                let spawner = context.child("trigger");
                let trigger = thread::spawn(move || spawner.spawn(|_| async {}))
                    .join()
                    .unwrap();
                spin_until(
                    || holding.load(Ordering::SeqCst),
                    "worker one never searched",
                );

                // Worker one's next look follows its wait, so holding it there
                // until the second task has run keeps a look after a stray
                // wake from taking it.
                on_next_park(&pool, 1, ParkPoint::AfterMessages, {
                    let ran_on = ran_on.clone();
                    move || {
                        spin_until(|| ran_on.lock().is_some(), "the second task never ran");
                    }
                });

                // Wake the second task here, then return once worker one's
                // look has left it and worker one waits for a wake, as a short
                // poll would.
                waker.lock().take().unwrap().wake();
                queued.store(true, Ordering::SeqCst);
                spin_until(
                    || is_waiting(&pool, 1) || ran_on.lock().is_some(),
                    "worker one never left the lone runnable",
                );
                (thread::current().id(), trigger)
            }
        });

        let (first_on, trigger) = first.await.unwrap();
        trigger.await.unwrap();
        second.await.unwrap();
        assert_eq!(first_on, root, "the first task ran elsewhere");
        assert_eq!(
            ran_on.lock().unwrap(),
            root,
            "the lone runnable was stolen from behind a short poll"
        );
    });
}

/// A spawner's burst runs in parallel with it, its first child included.
///
/// Worker one waits for the burst to be queued. It can then start every child
/// while the spawner stays in its poll, including the first child exported
/// along with the second.
#[test]
fn test_spawn_burst_children_are_stealable_at_once() {
    /// Tasks the spawner spawns in one poll.
    const CHILDREN: usize = 8;
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        every_worker_waits(&pool).await;

        // Worker one, woken by the burst's first global push, searches only
        // after this hook.
        let queued = Arc::new(AtomicBool::new(false));
        on_next_park(&pool, 1, ParkPoint::AfterMessages, {
            let queued = queued.clone();
            move || {
                spin_until(
                    || queued.load(Ordering::SeqCst),
                    "the burst was never queued",
                )
            }
        });

        let started = Arc::new(Mutex::new(Vec::new()));
        let spawner = context.child("spawner").spawn({
            let started = started.clone();
            move |context| async move {
                let children: Vec<_> = (0..CHILDREN)
                    .map(|_| {
                        let started = started.clone();
                        context.child("child").spawn(move |_| async move {
                            started.lock().push(thread::current().id());
                        })
                    })
                    .collect();
                queued.store(true, Ordering::SeqCst);
                spin_until(
                    || started.lock().len() == CHILDREN,
                    "a child of the burst never started",
                );
                (thread::current().id(), children)
            }
        });

        let (spawner_on, children) = spawner.await.unwrap();

        for child in children {
            child.await.unwrap();
        }

        assert!(
            started.lock().iter().all(|&on| on != spawner_on),
            "a child ran on its spawner's worker during the spawner's poll"
        );
    });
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

    Runner::new(config().with_worker_threads(3)).start(|context| async move {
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
                assert_eq!(thread::current().name(), Some("iouring-pool-1"));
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
    Runner::new(config().with_worker_threads(3)).start(|context| async move {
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
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
/// root has woken both tasks into its run queue, then lets the root's worker
/// drain that backlog before the last look's search.
#[test]
fn test_failed_search_after_the_last_look_publishes_again() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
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
        let woke = Arc::new(AtomicBool::new(false));
        on_next_park(&pool, 1, ParkPoint::BeforeIdle, {
            let pool = pool.clone();
            let searching = searching.clone();
            let drain = drain.clone();
            let woke = woke.clone();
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
                    || woke.load(Ordering::SeqCst) && pool.queue(0).is_stealable(),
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
        woke.store(true, Ordering::SeqCst);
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
            if context.shared.workers.state.lock().active == 0 {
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

        // Wait until no worker is active, so the origin worker has finished its cleanup.
        poll_fn(|cx| {
            if context.shared.workers.state.lock().active == 0 {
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

/// A task stolen alone runs before another steal can take it, since only a
/// spawn marks a lone runnable claimable and a steal marks nothing it moves.
///
/// Worker one steals the only task, a lone spawn, and holds it after returning
/// its search count until worker zero has searched and looked before its wait
/// or has run the task. The task must run on worker one.
#[test]
fn test_stolen_task_is_polled_before_another_steal() {
    Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        every_worker_waits(&pool).await;
        let thief = Arc::new(Mutex::new(None));
        let ran_on = Arc::new(Mutex::new(None));
        let looked = Arc::new(AtomicBool::new(false));
        on_next_park(&pool, 1, ParkPoint::Took, {
            let (thief, ran_on, looked) = (thief.clone(), ran_on.clone(), looked.clone());
            move || {
                *thief.lock() = Some(thread::current().id());
                spin_until(
                    || looked.load(Ordering::SeqCst) || ran_on.lock().is_some(),
                    "worker zero never looked for work",
                );
            }
        });

        on_next_park(&pool, 0, ParkPoint::BeforeWait, {
            let looked = looked.clone();
            move || looked.store(true, Ordering::SeqCst)
        });

        let task = context.spawn({
            let ran_on = ran_on.clone();
            move |_| async move {
                *ran_on.lock() = Some(thread::current().id());
            }
        });

        // A lone spawn wakes no worker, so notify worker one, which steals
        // it while this root spins. No push or wake follows.
        pool.mailbox(1).unparker.unpark();
        spin_until(|| thief.lock().is_some(), "worker one must steal");
        task.await.unwrap();
        assert_eq!(
            *ran_on.lock(),
            *thief.lock(),
            "worker zero stole the task back before its first poll"
        );
    });
}

/// The runnables a steal moves keep their order in the thief's run queue, so
/// the oldest runs first. The root wakes four idle tasks on worker zero, and
/// worker one, woken by that backlog, waits until all four are queued, then
/// steals the two oldest. The second wakes itself until the first has run, so
/// polling it first would let it hold the first back.
#[test]
fn test_stolen_runnables_are_polled_oldest_first() {
    /// Polls after which the second task stops waiting for the first, within
    /// one batch.
    const LIMIT: usize = 16;
    const _: () = assert!(LIMIT < BATCH_SIZE);

    let early = Runner::new(config().with_worker_threads(2)).start(|context| async move {
        let pool = context.shared.pool.clone();
        let wakers = Arc::new(Mutex::new([None, None, None, None]));
        let ran = Arc::new(AtomicBool::new(false));
        let early = Arc::new(AtomicUsize::new(0));

        // Each task records its waker on its first poll. Then the first
        // completes and the second waits for it.
        let tasks: Vec<Handle<()>> = (0..4)
            .map(|index| {
                let wakers = wakers.clone();
                let ran = ran.clone();
                let early = early.clone();
                let mut polls = 0;
                context.child("task").spawn(move |_| {
                    poll_fn(move |cx| {
                        polls += 1;
                        if polls == 1 {
                            wakers.lock()[index] = Some(cx.waker().clone());
                            return Poll::Pending;
                        }
                        if index != 1 || ran.load(Ordering::SeqCst) {
                            if index == 0 {
                                ran.store(true, Ordering::SeqCst);
                            }
                            return Poll::Ready(());
                        }
                        if early.fetch_add(1, Ordering::SeqCst) + 1 == LIMIT {
                            return Poll::Ready(());
                        }
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    })
                })
            })
            .collect();
        every_worker_waits(&pool).await;

        // Worker one, woken by the second wake's backlog, waits until the
        // fourth is queued as well.
        let queued = Arc::new(AtomicBool::new(false));
        on_next_park(&pool, 1, ParkPoint::AfterMessages, {
            let queued = queued.clone();
            move || {
                spin_until(
                    || queued.load(Ordering::SeqCst),
                    "the root must queue four tasks",
                );
            }
        });
        let wakers: Vec<Waker> = wakers
            .lock()
            .iter_mut()
            .map(|waker| waker.take().expect("every task must be polled once"))
            .collect();
        for waker in wakers {
            waker.wake();
        }
        queued.store(true, Ordering::SeqCst);

        // Worker zero spins in this root until the first task ran, so only
        // worker one can poll the first two.
        spin_until(
            || ran.load(Ordering::SeqCst),
            "worker one must run the first task",
        );
        for task in tasks {
            task.await.unwrap();
        }
        early.load(Ordering::SeqCst)
    });
    assert_eq!(
        early, 0,
        "the second task was polled {early} times before the first"
    );
}

/// A worker that steals one task from a backlog of woken tasks offers it to
/// the other workers before a catch-up's callbacks run, since a callback may
/// wait for exactly that task.
///
/// The root wakes two or three idle tasks into worker zero's run queue and
/// stays in its poll. The push that leaves two queued claims worker one, the
/// lowest parked worker, which holds a receive in its ring, so its kernel enter
/// is deferred. It steals the oldest task alone, half of the backlog rounded
/// down, and at that steal registers an already due timer, which only the
/// catch-up service collects. The timer's callback blocks on worker one until
/// the stolen task has run, which only worker two, parked, can do.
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

/// Run the callback test above with `woken` tasks woken behind the root.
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

    Runner::new(config().with_worker_threads(3)).start(|context| async move {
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
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (thief, ran_on) = (thief.clone(), ran_on.clone());
        Runner::new(config().with_worker_threads(3)).start(|context| async move {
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
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (took, progressed) = (took.clone(), progressed.clone());
        Runner::new(config().with_worker_threads(3)).start(move |context| async move {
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

            // The busy task lets the wakes of its start settle and waits until
            // worker zero and the third worker wait, then wakes both tasks into
            // its own run queue and keeps its worker busy until the root is
            // destroyed.
            let _busy = spawn_elsewhere(&context, {
                let pool = pool.clone();
                let wakers = woken.wakers.clone();
                let release = release.clone();
                async move {
                    let other = if thread::current().name() == Some("iouring-pool-1") {
                        2
                    } else {
                        1
                    };
                    thread::sleep(Duration::from_millis(50));
                    spin_until(
                        || is_waiting(&pool, 0) && is_waiting(&pool, other),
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
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (thief, ran_on) = (thief.clone(), ran_on.clone());
        Runner::new(config().with_worker_threads(3)).start(|context| async move {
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

    /// Spin until the callback has returned, which it does within the test's
    /// timeout, and check that it saw its task run, failing with `what`.
    fn check(&self, what: &str) {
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
/// The root wakes two idle tasks into worker zero's run queue and stays in its
/// poll. Worker one, with a receive in its ring, steals the older, and at that
/// steal defers a callback that blocks until the stolen task has run. Worker
/// two is held at a gate until that callback starts.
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

/// Run the stolen-batch callback test above with `woken` tasks woken behind
/// the root. The callback waits for the newest task of the stolen half.
fn callback_waits_for_a_task_in_a_stolen_batch(woken: usize) {
    Runner::new(config().with_worker_threads(3)).start(|context| async move {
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
    Runner::new(config().with_worker_threads(3)).start(|context| async move {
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
    Runner::new(config().with_worker_threads(3)).start(|context| async move {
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

/// Injects a topology of two-CPU domains over this thread's allowed CPUs and
/// returns the guard with the domains and the starting mask. Returns `None`,
/// after reporting the skip, when the mask is unreadable or allows fewer than
/// four CPUs, since homing then needs two usable domains of two cores the host
/// cannot provide.
fn inject_pairs(test: &str) -> Option<(impl Drop, Vec<Vec<usize>>, CpuSet)> {
    let Some(start) = CpuSet::current() else {
        placement_tests::skip(test, "the affinity mask is unreadable");
        return None;
    };
    let cpus = placement_tests::cpus(&start);
    if cpus.len() < 4 {
        placement_tests::skip(test, "fewer than four CPUs are allowed");
        return None;
    }
    let mut domains: Vec<Vec<usize>> = cpus.chunks(2).map(<[usize]>::to_vec).collect();
    if let Some(odd) = domains.pop_if(|last| last.len() == 1) {
        domains.last_mut().unwrap().extend(odd);
    }
    let injected = placement_tests::inject(placement_tests::topology(&domains, &[]));
    Some((injected, domains, start))
}

/// A test configuration that plans `workers` packed pool workers and the
/// strategies' groups from the cores.
fn planned(workers: usize) -> Config {
    config()
        .with_worker_threads(workers)
        .with_placement(Placement::Auto {
            runtime_share: None,
            shape: Shape::Packed,
        })
}

/// A test configuration that homes two pool workers in each of the first two
/// `domains` and leaves strategies one unhomed group.
fn manual(domains: &[Vec<usize>]) -> Config {
    config()
        .with_worker_threads(4)
        .with_placement(Placement::Manual {
            worker_homes: vec![
                Home::new(NZUsize!(2), domains[0].iter().copied()),
                Home::new(NZUsize!(2), domains[1].iter().copied()),
            ],
            strategy_groups: Vec::new(),
        })
}

#[test]
fn test_placement_without_topology_writes_no_mask() {
    let start = CpuSet::current();
    Runner::new(planned(4)).start(|context| async move {
        assert!(context.shared.placement.is_none());
        assert!(Charge::table().is_empty());
        drop(context.strategy_auto());
        assert_eq!(CpuSet::current(), start);
    });
    assert_eq!(CpuSet::current(), start);
}

#[test]
fn test_placement_default_writes_no_mask() {
    let Some((_injected, _, start)) = inject_pairs("test_placement_default_writes_no_mask") else {
        return;
    };
    assert_eq!(Config::default().placement(), &Placement::Inherit);
    Runner::new(config().with_worker_threads(4)).start(|context| async move {
        assert!(context.shared.placement.is_none());
        assert!(context.shared.rayon.is_none());
        assert!(Charge::table().is_empty());
        assert_eq!(CpuSet::current(), Some(start));
        let pool = context
            .child("pool")
            .spawn(|_| async { CpuSet::current() })
            .await
            .unwrap();
        assert_eq!(pool, Some(start));
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_placement_homes_workers_and_restores_worker_zero() {
    let Some((_injected, _, start)) =
        inject_pairs("test_placement_homes_workers_and_restores_worker_zero")
    else {
        return;
    };
    Runner::new(planned(4)).start(|context| async move {
        let placement = context.shared.placement.as_ref().unwrap();
        assert_eq!(placement.inherited(), start);

        // Two workers share each of two domains, and worker zero is homed.
        assert_eq!(placement.home(0), placement.home(1));
        assert_eq!(placement.home(2), placement.home(3));
        assert_ne!(placement.home(1), placement.home(2));
        assert_eq!(CpuSet::current(), Some(placement.home(0)));

        // Every worker entered its home before the root was built.
        let mut entered = placement.entered.lock().clone();
        entered.sort_by_key(|(index, _)| *index);
        let expected: Vec<_> = (0..4)
            .map(|index| (index, Some(placement.home(index))))
            .collect();
        assert_eq!(entered, expected);
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_placement_refused_home_keeps_the_starting_mask() {
    let Some((_injected, _, start)) =
        inject_pairs("test_placement_refused_home_keeps_the_starting_mask")
    else {
        return;
    };

    // A refused home, of a pool worker or of worker zero, leaves that worker
    // on the starting mask, and every other worker on its home.
    for refused in [2, 0] {
        let _refused = placement_tests::refuse(refused);
        Runner::new(planned(4)).start(move |context| async move {
            let placement = context.shared.placement.as_ref().unwrap();
            let mut entered = placement.entered.lock().clone();
            entered.sort_by_key(|(index, _)| *index);
            let expected: Vec<_> = (0..4)
                .map(|index| {
                    let mask = if index == refused {
                        start
                    } else {
                        placement.home(index)
                    };
                    (index, Some(mask))
                })
                .collect();
            assert_eq!(entered, expected);
            assert_eq!(CpuSet::current(), expected[0].1);
        });
        assert_eq!(CpuSet::current(), Some(start));
    }
}

#[test]
fn test_placement_restores_worker_zero_on_unwind() {
    let Some((_injected, _, start)) = inject_pairs("test_placement_restores_worker_zero_on_unwind")
    else {
        return;
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(planned(2)).start(|context| async move {
            let placement = context.shared.placement.as_ref().unwrap();
            assert_eq!(CpuSet::current(), Some(placement.home(0)));
            assert_ne!(CpuSet::current(), Some(start));
            panic!("the root fails");
        })
    }));
    assert!(result.is_err());
    assert_eq!(CpuSet::current(), Some(start));
}

/// The masks a strategy build sees through `context`: the calling thread's
/// mask just before and just after the build, read on the same thread with
/// no await between, and the mask each of the strategy's two threads started
/// with.
struct StrategyMasks {
    before: Option<CpuSet>,
    after: Option<CpuSet>,
    threads: Vec<Option<CpuSet>>,
}

/// Builds a strategy of two threads through `context` and returns its masks.
async fn strategy_masks(context: &Context) -> StrategyMasks {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let builder = ThreadPoolBuilder::new(NZUsize!(2)).start_handler({
        let seen = seen.clone();
        move |_| seen.lock().push(CpuSet::current())
    });
    let before = CpuSet::current();
    let strategy = context.strategy_with(NZUsize!(2), builder);
    let after = CpuSet::current();
    let deadline = Instant::now() + TEST_TIMEOUT;
    while seen.lock().len() < 2 {
        assert!(Instant::now() < deadline, "the strategy threads must start");
        context.sleep(Duration::from_millis(1)).await;
    }
    drop(strategy);
    let threads = seen.lock().clone();
    StrategyMasks {
        before,
        after,
        threads,
    }
}

#[test]
fn test_placement_gives_strategies_and_dedicated_threads_the_starting_mask() {
    let Some((_injected, domains, start)) =
        inject_pairs("test_placement_gives_strategies_and_dedicated_threads_the_starting_mask")
    else {
        return;
    };
    Runner::new(manual(&domains)).start(|context| async move {
        let home = context.shared.placement.as_ref().unwrap().home(0);
        assert_eq!(home, placement_tests::set(domains[0].iter().copied()));

        // An unhomed strategy group built on worker zero sees every allowed
        // CPU, and the worker keeps its home.
        let masks = strategy_masks(&context).await;
        assert_eq!(masks.threads, [Some(start), Some(start)]);
        assert_eq!(masks.before, Some(home));
        assert_eq!(masks.after, Some(home));
        drop(context.strategy(NZUsize!(2)));
        assert_eq!(CpuSet::current(), Some(home));

        // So does one built by a task on any pool worker.
        let masks = context
            .child("pool")
            .spawn(|context| async move { strategy_masks(&context).await })
            .await
            .unwrap();
        assert_eq!(masks.threads, [Some(start), Some(start)]);
        assert_ne!(masks.before, Some(start));
        assert_eq!(masks.after, masks.before);

        // Dedicated and blocking threads start with the starting mask.
        let dedicated = context
            .child("dedicated")
            .dedicated()
            .spawn(|_| async { CpuSet::current() })
            .await
            .unwrap();
        assert_eq!(dedicated, Some(start));
        let blocking = context
            .child("blocking")
            .shared(true)
            .spawn(|_| async { CpuSet::current() })
            .await
            .unwrap();
        assert_eq!(blocking, Some(start));

        // A native thread a task spawns itself inherits its worker's home.
        let native = thread::spawn(CpuSet::current).join().unwrap();
        assert_eq!(native, Some(home));
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_placement_widens_from_any_thread() {
    let Some((_injected, domains, start)) = inject_pairs("test_placement_widens_from_any_thread")
    else {
        return;
    };
    let narrow = placement_tests::set([domains[0][0]]);
    Runner::new(manual(&domains)).start(|context| async move {
        // A dedicated task whose thread was narrowed builds a strategy and
        // spawns a dedicated task that both get the starting mask, and keeps
        // its own mask.
        let (masks, child, after) = context
            .child("dedicated")
            .dedicated()
            .spawn(move |context| async move {
                assert!(narrow.apply());
                let masks = strategy_masks(&context).await;
                let child = context
                    .child("child")
                    .dedicated()
                    .spawn(|_| async { CpuSet::current() })
                    .await
                    .unwrap();
                (masks, child, CpuSet::current())
            })
            .await
            .unwrap();
        assert_eq!(masks.threads, [Some(start), Some(start)]);
        assert_eq!(masks.before, Some(narrow));
        assert_eq!(masks.after, Some(narrow));
        assert_eq!(child, Some(start));
        assert_eq!(after, Some(narrow));
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_planned_runner_homes_workers_and_plans_strategies() {
    let Some((_injected, _, start)) =
        inject_pairs("test_planned_runner_homes_workers_and_plans_strategies")
    else {
        return;
    };
    let cores = placement_tests::cpus(&start).len();
    Runner::new(planned(4)).start(move |context| async move {
        // Four workers fill two of the injected two-core domains, and the
        // runner charges every allowed core to the occupancy table.
        assert_eq!(context.worker_threads(), 4);
        let homes = context.shared.placement.as_ref().unwrap();
        assert_eq!(homes.inherited(), start);
        let homes = homes.homes();
        assert_eq!(homes.len(), 4);
        assert_eq!(homes[0], homes[1]);
        assert_eq!(homes[2], homes[3]);
        assert_ne!(homes[1], homes[2]);
        let charged: u128 = Charge::table().iter().map(|&(_, count)| count).sum();
        assert_eq!(charged, cores as u128);

        // The default strategy parallelism is the cores the workers leave, and
        // strategies of that or another parallelism build and run.
        assert_eq!(
            context.strategy_parallelism().get(),
            cores.saturating_sub(4).max(1)
        );
        for strategy in [context.strategy_auto(), context.strategy(NZUsize!(3))] {
            let doubled = strategy.map_collect_vec(0..64usize, |value| value * 2);
            assert_eq!(doubled, (0..64).map(|value| value * 2).collect::<Vec<_>>());
        }
        assert_eq!(CpuSet::current(), Some(homes[0]));
    });
    assert_eq!(CpuSet::current(), Some(start));
    assert!(Charge::table().is_empty());
}

#[test]
fn test_planned_runner_releases_occupancy_on_unwind() {
    let Some((_injected, _, start)) =
        inject_pairs("test_planned_runner_releases_occupancy_on_unwind")
    else {
        return;
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(planned(4)).start(|_| async move {
            assert!(!Charge::table().is_empty());
            panic!("the root fails");
        })
    }));
    assert!(result.is_err());
    assert!(Charge::table().is_empty());
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_planned_runner_in_one_domain_writes_no_mask() {
    let Some(start) = CpuSet::current() else {
        return placement_tests::skip(
            "test_planned_runner_in_one_domain_writes_no_mask",
            "the affinity mask is unreadable",
        );
    };
    let cpus = placement_tests::cpus(&start);
    let _injected =
        placement_tests::inject(placement_tests::topology(std::slice::from_ref(&cpus), &[]));
    let mut cfg = config().with_placement(Placement::Auto {
        runtime_share: None,
        shape: Shape::Cells,
    });
    cfg.worker_threads_set = false;
    Runner::new(cfg).start(|context| async move {
        // Half of the cores, at least four of them, and the rest for the
        // strategies, without a mask, though the domain is charged.
        let cores = cpus.len();
        let workers = cores.div_ceil(2).max(cores.min(4)).min(MAX_WORKERS);
        assert_eq!(context.worker_threads(), workers);
        let parallelism = context.strategy_parallelism().get();
        assert_eq!(parallelism, cores.saturating_sub(workers).max(1));
        assert!(context.shared.placement.is_none());
        assert_eq!(context.shared.start, Some(start));
        assert_eq!(
            Charge::table(),
            [(cpus[0], (workers + parallelism) as u128)]
        );
        let masks = context
            .child("pool")
            .spawn(|_| async { CpuSet::current() })
            .await
            .unwrap();
        assert_eq!(masks, Some(start));
        drop(context.strategy_auto());
        assert_eq!(CpuSet::current(), Some(start));
    });
    assert_eq!(CpuSet::current(), Some(start));
    assert!(Charge::table().is_empty());
}

#[test]
#[should_panic(expected = "must match the manual worker homes")]
fn test_manual_placement_rejects_a_conflicting_worker_count() {
    let cfg = config()
        .with_worker_threads(3)
        .with_placement(Placement::Manual {
            worker_homes: vec![Home::new(NZUsize!(2), [0])],
            strategy_groups: Vec::new(),
        });
    Runner::new(cfg).start(|_| async {});
}

#[test]
fn test_planned_runner_without_homes_keeps_the_starting_mask() {
    let Some(start) = CpuSet::current() else {
        return placement_tests::skip(
            "test_planned_runner_without_homes_keeps_the_starting_mask",
            "the affinity mask is unreadable",
        );
    };
    let cpus = placement_tests::cpus(&start);
    if cpus.len() < 2 {
        return placement_tests::skip(
            "test_planned_runner_without_homes_keeps_the_starting_mask",
            "one CPU is allowed, so no thread can be narrowed",
        );
    }
    let _injected =
        placement_tests::inject(placement_tests::topology(std::slice::from_ref(&cpus), &[]));
    let narrow = placement_tests::set([cpus[0]]);
    Runner::new(planned(2)).start(move |context| async move {
        // One domain writes no worker mask, but a narrowed thread still builds
        // strategies and dedicated threads on the starting mask.
        assert!(context.shared.placement.is_none());
        let (masks, child, after) = context
            .child("dedicated")
            .dedicated()
            .spawn(move |context| async move {
                assert!(narrow.apply());
                let masks = strategy_masks(&context).await;
                let child = context
                    .child("child")
                    .dedicated()
                    .spawn(|_| async { CpuSet::current() })
                    .await
                    .unwrap();
                (masks, child, CpuSet::current())
            })
            .await
            .unwrap();
        assert_eq!(masks.threads, [Some(start), Some(start)]);
        assert_eq!(masks.after, Some(narrow));
        assert_eq!(child, Some(start));
        assert_eq!(after, Some(narrow));
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_planned_runner_under_a_cpu_quota_writes_no_mask() {
    let Some((_injected, _, start)) =
        inject_pairs("test_planned_runner_under_a_cpu_quota_writes_no_mask")
    else {
        return;
    };
    let _quota = placement_tests::quota(2);
    let mut cfg = config().with_placement(Placement::Auto {
        runtime_share: None,
        shape: Shape::Auto,
    });
    cfg.worker_threads_set = false;
    Runner::new(cfg).start(move |context| async move {
        assert_eq!(context.worker_threads(), 2);
        assert_eq!(context.strategy_parallelism().get(), 1);
        assert!(context.shared.placement.is_none());
        assert!(Charge::table().is_empty());
        let pool = context
            .child("pool")
            .spawn(|_| async { CpuSet::current() })
            .await
            .unwrap();
        assert_eq!(pool, Some(start));
    });

    // An explicit worker count still wins.
    Runner::new(planned(4)).start(|context| async move {
        assert_eq!(context.worker_threads(), 4);
        assert!(context.shared.placement.is_none());
    });
}

#[test]
fn test_worker_zero_refused_return_home_is_a_refused_home() {
    let Some((_injected, domains, start)) =
        inject_pairs("test_worker_zero_refused_return_home_is_a_refused_home")
    else {
        return;
    };

    // Worker zero enters its home and widens to start the others, and then
    // the kernel refuses its return home. An automatic runner goes on with
    // worker zero on the starting mask.
    let denied = placement_tests::deny_after(2);
    Runner::new(planned(4)).start(move |_| async move {
        assert_eq!(CpuSet::current(), Some(start));
    });
    drop(denied);
    assert_eq!(CpuSet::current(), Some(start));

    // A manual runner fails before its root runs.
    let denied = placement_tests::deny_after(2);
    let result = catch_unwind(AssertUnwindSafe(|| {
        Runner::new(manual(&domains)).start(|_| async { panic!("the root must not run") });
    }));
    drop(denied);
    let message = extract_panic_message(&*result.unwrap_err());
    assert!(
        message.contains("refused manual home of pool worker 0"),
        "{message}"
    );
    assert_eq!(CpuSet::current(), Some(start));
    assert!(Charge::table().is_empty());
}

#[test]
fn test_manual_placement_fails_on_a_refused_home() {
    let Some((_injected, domains, start)) =
        inject_pairs("test_manual_placement_fails_on_a_refused_home")
    else {
        return;
    };
    for refused in [2, 0] {
        let _refused = placement_tests::refuse(refused);
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(manual(&domains)).start(|_| async {});
        }));
        let message = extract_panic_message(&*result.unwrap_err());
        assert!(
            message.contains(&format!("refused manual home of pool worker {refused}")),
            "{message}"
        );
        assert_eq!(CpuSet::current(), Some(start));
        assert!(Charge::table().is_empty());
    }
}

#[test]
fn test_manual_strategy_groups_apply_within_one_domain() {
    let Some(start) = CpuSet::current() else {
        return placement_tests::skip(
            "test_manual_strategy_groups_apply_within_one_domain",
            "the affinity mask is unreadable",
        );
    };
    let cpus = placement_tests::cpus(&start);
    if cpus.len() < 4 {
        return placement_tests::skip(
            "test_manual_strategy_groups_apply_within_one_domain",
            "fewer than four CPUs are allowed",
        );
    }
    let _injected =
        placement_tests::inject(placement_tests::topology(std::slice::from_ref(&cpus), &[]));
    let reserved = placement_tests::set(cpus[2..4].iter().copied());
    let cfg = config().with_placement(Placement::Manual {
        worker_homes: vec![Home::new(NZUsize!(1), cpus[..2].iter().copied())],
        strategy_groups: vec![Home::new(NZUsize!(2), cpus[2..4].iter().copied())],
    });
    Runner::new(cfg).start(move |context| async move {
        // The worker and the strategy keep the CPUs reserved for them inside
        // the one domain. A strategy thread applies its mask after the start
        // handler, so its mask is read from outside until it settles.
        assert_eq!(
            CpuSet::current(),
            Some(placement_tests::set(cpus[..2].iter().copied()))
        );
        let threads = Arc::new(Mutex::new(Vec::new()));
        let builder = ThreadPoolBuilder::new(NZUsize!(2)).start_handler({
            let threads = threads.clone();
            move |_| threads.lock().push(placement_tests::thread_id())
        });
        let strategy = context.strategy_with(NZUsize!(2), builder);
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            let masks: Vec<_> = threads
                .lock()
                .iter()
                .map(|&thread| placement_tests::mask_of(thread))
                .collect();
            if masks.len() == 2 && masks.iter().all(|&mask| mask == Some(reserved)) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the strategy threads must take the reserved CPUs: {masks:?}"
            );
            context.sleep(Duration::from_millis(1)).await;
        }
        drop(strategy);

        // A thread that cannot take the starting mask, or whose write to take
        // it the kernel narrows short of the reserved CPUs, cannot build
        // groups on CPUs outside its own. The narrowed thread gets its own
        // mask back.
        let home = placement_tests::set(cpus[..2].iter().copied());
        let narrowed = placement_tests::set(cpus[..3].iter().copied());
        for clipped in [false, true] {
            let denied = (!clipped).then(|| placement_tests::deny_after(0));
            let clip = clipped.then(|| placement_tests::clip_to(narrowed));
            let result = catch_unwind(AssertUnwindSafe(|| context.strategy(NZUsize!(2))));
            drop((denied, clip));
            let message = extract_panic_message(&*result.unwrap_err());
            assert!(
                message.contains("manual strategy groups need the runner's starting mask"),
                "{message}"
            );
            assert_eq!(CpuSet::current(), Some(home));
        }
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_manual_strategy_needs_only_the_cpus_of_its_scaled_groups() {
    let Some(start) = CpuSet::current() else {
        return placement_tests::skip(
            "test_manual_strategy_needs_only_the_cpus_of_its_scaled_groups",
            "the affinity mask is unreadable",
        );
    };
    let cpus = placement_tests::cpus(&start);
    if cpus.len() < 4 {
        return placement_tests::skip(
            "test_manual_strategy_needs_only_the_cpus_of_its_scaled_groups",
            "fewer than four CPUs are allowed",
        );
    }
    let _injected =
        placement_tests::inject(placement_tests::topology(std::slice::from_ref(&cpus), &[]));
    let home = placement_tests::set(cpus[..2].iter().copied());
    let cfg = config().with_placement(Placement::Manual {
        worker_homes: vec![Home::new(NZUsize!(1), cpus[..2].iter().copied())],
        strategy_groups: vec![
            Home::new(NZUsize!(2), cpus[..2].iter().copied()),
            Home::new(NZUsize!(1), cpus[2..4].iter().copied()),
        ],
    });
    Runner::new(cfg).start(move |context| async move {
        // Scaled to two workers, the plan keeps only the group on worker
        // zero's CPUs, which worker zero can build without the starting mask.
        let rayon = context.shared.rayon.as_ref().unwrap();
        assert_eq!(
            rayon.plan(NZUsize!(2)).homes(),
            [Home::new(NZUsize!(2), cpus[..2].iter().copied())]
        );
        let denied = placement_tests::deny_after(0);
        drop(context.strategy(NZUsize!(2)));
        drop(denied);
        assert_eq!(CpuSet::current(), Some(home));

        // At the default parallelism, the group on the other CPUs needs the
        // starting mask.
        let denied = placement_tests::deny_after(0);
        let result = catch_unwind(AssertUnwindSafe(|| context.strategy(NZUsize!(3))));
        drop(denied);
        let message = extract_panic_message(&*result.unwrap_err());
        assert!(
            message.contains("manual strategy groups need the runner's starting mask"),
            "{message}"
        );
        assert_eq!(CpuSet::current(), Some(home));
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_refused_return_after_a_strategy_build_is_a_refused_home() {
    let Some((_injected, domains, start)) =
        inject_pairs("test_refused_return_after_a_strategy_build_is_a_refused_home")
    else {
        return;
    };

    // The kernel lets worker zero take the starting mask to build a strategy
    // but refuses its return home. An automatic runner goes on with worker
    // zero on the starting mask and without its worker map.
    Runner::new(planned(4)).start(move |context| async move {
        assert_ne!(CpuSet::current(), Some(start));
        assert!(context.shared.pool.map().is_some());
        let denied = placement_tests::deny_after(1);
        let strategy = context.strategy(NZUsize!(2));
        drop(denied);
        assert_eq!(CpuSet::current(), Some(start));
        assert!(context.shared.pool.map().is_none());
        drop(strategy);
    });
    assert_eq!(CpuSet::current(), Some(start));

    // A manual runner panics instead of returning the strategy.
    Runner::new(manual(&domains)).start(move |context| async move {
        assert_ne!(CpuSet::current(), Some(start));
        let denied = placement_tests::deny_after(1);
        let result = catch_unwind(AssertUnwindSafe(|| context.strategy(NZUsize!(2))));
        drop(denied);
        let message = extract_panic_message(&*result.unwrap_err());
        assert!(
            message.contains("refused manual home of pool worker 0"),
            "{message}"
        );
        assert_eq!(CpuSet::current(), Some(start));
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_refused_return_after_a_panicking_strategy_build_is_a_refused_home() {
    const TEST: &str = "test_refused_return_after_a_panicking_strategy_build_is_a_refused_home";
    let Some((_injected, domains, start)) = inject_pairs(TEST) else {
        return;
    };

    // Worker zero, homed on the first domain, takes a mask that the kernel
    // narrows to that domain and one CPU of the second, short of the strategy
    // group there, so the build panics, and the kernel then refuses its return
    // home. The refused home's panic replaces the build's, and the worker map
    // is off.
    let home = placement_tests::set(domains[0].iter().copied());
    let narrowed = placement_tests::set(domains[0].iter().chain(&domains[1][..1]).copied());
    let cfg = config()
        .with_worker_threads(4)
        .with_placement(Placement::Manual {
            worker_homes: vec![
                Home::new(NZUsize!(2), domains[0].iter().copied()),
                Home::new(NZUsize!(2), domains[1].iter().copied()),
            ],
            strategy_groups: vec![Home::new(NZUsize!(2), domains[1].iter().copied())],
        });
    Runner::new(cfg).start(move |context| async move {
        assert_eq!(CpuSet::current(), Some(home));
        assert!(context.shared.pool.map().is_some());
        let clip = placement_tests::clip_to(narrowed);
        let denied = placement_tests::deny_after(1);
        let result = catch_unwind(AssertUnwindSafe(|| context.strategy(NZUsize!(2))));
        drop((denied, clip));
        let message = extract_panic_message(&*result.unwrap_err());
        assert!(
            message.contains("refused manual home of pool worker 0"),
            "{message}"
        );
        assert_eq!(CpuSet::current(), Some(narrowed));
        assert!(context.shared.pool.map().is_none());
    });
    assert_eq!(CpuSet::current(), Some(start));

    // An automatic runner handles the refused return home, which turns its
    // worker map off, and then resumes the panic of a build that fails, as
    // one that takes over the calling thread does when a group has a home.
    Runner::new(planned(4)).start(move |context| async move {
        let parallelism = context.strategy_parallelism();
        let rayon = context.shared.rayon.as_ref().unwrap();
        if rayon
            .plan(parallelism)
            .homes()
            .iter()
            .all(|home| home.cpus().is_empty())
        {
            return placement_tests::skip(TEST, "no strategy group has a home");
        }
        assert_ne!(CpuSet::current(), Some(start));
        assert!(context.shared.pool.map().is_some());
        let builder = ThreadPoolBuilder::new(parallelism).use_current_thread();
        let denied = placement_tests::deny_after(1);
        let result = catch_unwind(AssertUnwindSafe(|| {
            context.strategy_with(parallelism, builder)
        }));
        drop(denied);
        let message = extract_panic_message(&*result.unwrap_err());
        assert!(
            message.contains("the io_uring Rayon thread pool must build"),
            "{message}"
        );
        assert_eq!(CpuSet::current(), Some(start));
        assert!(context.shared.pool.map().is_none());
    });
    assert_eq!(CpuSet::current(), Some(start));
}

#[test]
fn test_placement_map_needs_every_home() {
    let Some((_injected, _, _start)) = inject_pairs("test_placement_map_needs_every_home") else {
        return;
    };

    // Two homes of two workers each give the pool a map.
    Runner::new(planned(4)).start(|context| async move {
        let map = context
            .shared
            .pool
            .map()
            .expect("two homes must give a map");
        assert_eq!(map.peers(0), 0b0011);
        assert_eq!(map.peers(3), 0b1100);
    });

    // A refused home, of a pool worker or of worker zero, disables it before
    // the root runs.
    for refused in [2, 0] {
        let _refused = placement_tests::refuse(refused);
        Runner::new(planned(4)).start(|context| async move {
            assert!(context.shared.placement.is_some());
            assert!(context.shared.pool.map().is_none());
        });
    }

    // One domain's worth of workers has no map.
    Runner::new(planned(2)).start(|context| async move {
        assert!(context.shared.placement.is_some());
        assert!(context.shared.pool.map().is_none());
    });
}

#[test]
fn test_placement_map_follows_drift_through_waits() {
    let Some((_injected, _, _start)) =
        inject_pairs("test_placement_map_follows_drift_through_waits")
    else {
        return;
    };
    Runner::new(planned(4)).start(|context| async move {
        let homes = context.shared.placement.as_ref().unwrap().homes().to_vec();
        assert!(context.shared.pool.map().is_some());

        // Worker zero moves to worker two's domain and sleeps with nothing else
        // to wake it, so only a timeout ends its wait, and the map goes off.
        assert!(homes[2].apply());
        context.sleep(Duration::from_millis(20)).await;
        assert!(context.shared.pool.map().is_none());

        // Back home, the next timed wait turns the map on again.
        assert!(homes[0].apply());
        context.sleep(Duration::from_millis(20)).await;
        assert!(context.shared.pool.map().is_some());

        // A wait that a notification ends samples the CPU as well.
        let notified = || {
            let (sender, receiver) = oneshot::channel();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                let _ = sender.send(());
            });
            receiver
        };
        assert!(homes[2].apply());
        notified().await.unwrap();
        assert!(context.shared.pool.map().is_none());
        assert!(homes[0].apply());
        notified().await.unwrap();
        assert!(context.shared.pool.map().is_some());

        // With a receive in flight on worker zero, its waits are in its
        // io_uring ring, and these sample the CPU too.
        let (socket, _peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let fd: Arc<OwnedFd> = Arc::new(socket.into());
        let mut recv = Operation::register(Request::Recv(RecvRequest {
            fd,
            buf: IoBufMut::with_capacity(1),
            offset: 0,
            len: 1,
            exact: true,
            deadline: None,
        }));
        assert!(futures::poll!(&mut recv).is_pending());
        assert!(homes[2].apply());
        context.sleep(Duration::from_millis(20)).await;
        assert!(context.shared.pool.map().is_none());
        assert!(homes[0].apply());
        context.sleep(Duration::from_millis(20)).await;
        assert!(context.shared.pool.map().is_some());
        assert!(futures::poll!(&mut recv).is_pending());
    });
}
