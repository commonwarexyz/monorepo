//! Worker execution and runner-wide lifecycle.
//!
//! A [pool] of workers polls ordinary tasks, worker zero on the calling thread
//! and the others on threads of their own. Dedicated and blocking tasks each
//! get a separate thread and io_uring ring. All workers share configuration and
//! services through [`Shared`], while execution state stays in each worker's
//! [`Local`].
//!
//! [pool]: super::sched::pool
//!
//! ## Layout
//!
//! This module holds the runner, each worker's turn (poll, service, park) and
//! shutdown, and [operation](super::operation) holds the futures that the
//! storage and network adapters await. Both build on two directories:
//!
//! - [engine](super::engine): one worker's ring and the requests on it, the
//!   deferred callback batch, the mailbox, and the futex parker.
//! - [sched](super::sched): tasks and their wakers, run queues, the pool and
//!   its idle protocol, sleep timers, and the state each worker thread owns.
//!
//! In production the scheduler depends on the engine. Both use the
//! [slab](super::slab) and [wheel](super::wheel) containers and the panic
//! boundary in [panics](super::panics). [spinner](super::spinner) sets the spin
//! policy of an idle worker.
//!
//! ## State and ownership
//!
//! ```text
//! Context
//!   +-- Shared (Arc) <-------------------------- Worker.shared
//!   |     +-- Config, metrics, stop/panic signals
//!   |     +-- Network, Storage
//!   |     +-- Pool <--------------------------- task headers (Weak)
//!   |     |     +-- each pool worker's mailbox and timers
//!   |     |     +-- Queues (global queue, shared ends of the run queues)
//!   |     |     +-- Idle (idle set, search count, unparkers)
//!   |     |     `-- shutdown barrier
//!   |     +-- Tasks (every live ordinary task, for teardown)
//!   |     `-- Workers <------------------------ ActiveWorker
//!   `-- supervision tree
//!
//! Worker (one per thread)
//!   +-- Scope --------------------------------> CURRENT (TLS)
//!   |                                               |
//!   +-- Rc<RefCell<Local>> <------------------------+
//!   |     +-- seat (pool workers only)
//!   |     |     +-- Ready (owner's end of the worker's run queue)
//!   |     |     `-- Pool (Arc)
//!   |     +-- timers::WorkerTimers (this worker's end of its timers)
//!   |     |     +-- Timers (Arc, the pool's on a pool worker: sleep
//!   |     |     |       registrations and their deadlines)
//!   |     |     `-- cached timers bound, IDs of sleeps dropped here,
//!   |     |           time of the next check of the peers' timers
//!   |     +-- ServiceClock (service time, stale after an idle wait)
//!   |     +-- Driver
//!   |     |     +-- io_uring ring (SQ/CQ)
//!   |     |     +-- Waiters (requests and unconsumed results)
//!   |     |     +-- ready queue and storage backlog, permit waits,
//!   |     |     |     deadlines, cancellations (IDs)
//!   |     |     `-- RingWait (keepalive of the worker's word, whether a
//!   |     |           wait must be staged)
//!   |     +-- Mailbox (messages, mail flag, unparker of the worker's word)
//!   |     `-- Deferred (callbacks and retired owners)
//!   +-- Shared (Arc)
//!   +-- parker (the only handle that waits on the worker's word)
//!   +-- inbox (batch taken from Mailbox)
//!   +-- deferred (batch detached from Local)
//!   `-- panics (first failure retained through cleanup)
//! ```
//!
//! A pool worker's [`Shift`] keeps the pick cadence for one call to
//! [`Worker::drive`]. The drive loop holds its [`Searcher`] for idle
//! publication and search counts.
//!
//! [`Scope`] installs checked thread-local access. Task polls, callbacks, and
//! user destructors run outside local borrows. [`Worker::callbacks`] swaps the
//! local [`Deferred`] batch into the worker before running it, so callbacks can
//! reenter [`Local`] and append another batch.
//!
//! The root is pinned separately and passed to [`Worker::drive`]. On a
//! dedicated worker, the dedicated or blocking task it was started for runs as
//! its root. Pool workers after worker zero run a root that ends when worker
//! zero stops the pool.
//!
//! ## Task placement
//!
//! Factories run on the spawning caller. Registration allocates an ordinary
//! task and retains it in [`Tasks`] on the caller's thread, then delivers its
//! first runnable. A pool worker keeps it when it is the pool's only worker,
//! or when nothing else is queued there and it is the first spawn of the poll
//! running there, or a spawn outside any poll. The second spawn of a poll takes
//! the first back if it is still queued alone and pushes both into the global
//! queue as a pair, which wakes up to two parked workers and which takes
//! return one at a time. Every other spawn, including one from a busy pool
//! worker and every later spawn of the poll, goes to the pool's global queue,
//! which wakes a parked worker.
//!
//! A wake queues the task in the run queue of the pool worker that wakes it. A
//! wake from outside the pool or on a closing worker pushes it into the global
//! queue, which any pool worker takes from. A wake during a poll requeues the
//! task on its poller. A queued task can still move, to the global queue when
//! its run queue overflows or to a worker that steals it, as the
//! [pool](super::sched::pool) describes.
//!
//! A push that leaves two or more queued runnables offers them to a parked
//! worker unless an existing search count covers finding or handing on that
//! work. A lone runnable wakes no one, and a worker looking for work takes it
//! only if a spawn queued it. Its owner usually polls a lone woken runnable
//! next, so this keeps tasks that work together on one worker from splitting,
//! and one stuck behind its owner's long poll waits for its owner. A count
//! can belong to a searching worker or to a wake that has reserved it but has
//! not yet claimed a worker.
//!
//! ```text
//! ordinary spawn:
//!   check Tasks --> factory --> Task::register
//!     +-- pool worker alone, or quiet on its poll's first spawn --> run queue
//!     +-- second spawn of a poll, first still queued alone
//!     |     --> both, as a pair --> global queue
//!     `-- otherwise --> global queue --> any pool worker
//!                                          +-- first: poll
//!                                          `-- rest: run queue, none from
//!                                              a pair
//!
//! dedicated / blocking spawn:
//!   Workers::reserve --> factory --> new thread
//!                                      |
//!                                      v
//!                               Worker::run_task
//!                                      |
//!                                      v
//!                               drop ActiveWorker
//! ```
//!
//! [`ActiveWorker`] keeps the launch counted from before factory construction
//! until worker cleanup and failure reporting finish. It retains only the
//! [`Workers`] barrier, allowing that worker's [`Shared`] owners to be released first.
//!
//! I/O and sleeps register directly with the worker that first polls them. When
//! I/O is polled later on another worker, the registering worker forwards its
//! result through a channel. Later polls of a sleep use its registering
//! worker's timers even on another thread. A drop on that worker queues removal
//! while the worker is open. Otherwise the drop removes the registration
//! directly (see [`super::sched::timers`]). Mailboxes carry root wakes and the
//! observation transfers and cancellations of I/O.
//!
//! Each turn polls a bounded batch of tasks and checks the root's wake flag,
//! services I/O and timers, and applies a bounded batch of mailbox messages.
//! Deferred callbacks run between these phases. A turn observes its worker's
//! word after the polls and before it checks any source of work. A pool worker
//! sizes its batches so that a turn lasts about [`BATCH_TIME`], and ends a
//! batch early when its next sleep or request deadline comes due. While the
//! latest service pass left due sleeps, request deadlines, cancellations, or
//! kernel task work behind, it also ends its batch once it has polled for
//! [`BACKLOG_SLICE`] and its run queue has room. A pool worker's service also
//! expires the due timers of a peer stalled in a long poll (see
//! [`super::sched::timers`]).
//!
//! A pool worker looks at the global queue first at most every
//! [`Config::with_global_queue_interval`] picks, and about every
//! [`GLOBAL_CHECK`] of polling when its polls are long. Such a forced look,
//! when a measured rate of long polls has brought it forward, takes only one
//! runnable if the worker has peers, its run queue holds at most one runnable,
//! and its last take moved a share. On other picks it tries the global queue if
//! its run queue is empty and the global mirror is nonzero. Taking a share
//! returns one runnable to poll next and queues the rest in the run queue, no
//! more than it has room for and no more than would fill it to half. A share
//! stops before the range of runnables offered after a steal or exported as a
//! pair of spawns, and a take in that range returns only the oldest. A pool
//! worker that finds both queues empty after a service pass tries to steal
//! before parking, or relies on workers already holding search counts when the
//! search cap refuses it. Several workers can recheck the same queue.
//!
//! [`GLOBAL_CHECK`]: super::sched::pool::GLOBAL_CHECK
//!
//! Before parking, the worker checks readiness again because polls and
//! callbacks can produce more work. Pool workers coordinate through
//! [`Searcher`], and every worker waits through the [`Parker`] it starts with.
//! See [`super::sched::idle`] for parking order.
//!
//! A held search count suppresses kicks, so a worker returns it before user
//! code and before another turn without parking. Every drive-loop exit,
//! including unwinding, withdraws any live idle publication and returns a held
//! count before root destruction.
//!
//! ## Shutdown
//!
//! Once worker zero is running, runner exit follows this order:
//!
//! ```text
//! root completes or fails
//!   |
//!   v
//! destroy root (TLS and mailbox still available)
//!   |
//!   v
//! close worker registry, task set, and global queue
//!   |
//!   v
//! abort spawned tasks through the supervision tree, stop the other pool workers
//!   |
//!   v
//! every pool worker discards its run queue and drains the task set
//!   |
//!   v
//! every pool worker waits for the others to finish polling and draining
//!   |
//!   v
//! pool workers close mailbox, timers,           --> join the pool workers
//!   and io_uring ring                                |
//!                                                    v
//!                                  collect a pool worker failure the root missed
//!                                                    |
//!                                                    v
//!                                  wait for dedicated workers to finish
//!                                                    |
//!                                                    v
//!                                        return result or resume panic
//! ```
//!
//! No pool worker closes its mailbox, its timers or its io_uring ring until
//! every pool worker has drained the set and finished its last poll, since a
//! task polled on one worker can hold registrations on another. That worker's
//! mailbox forwards the results of its requests, and a sleep polled in its
//! closed timers before its deadline panics. A dedicated worker closes its
//! mailbox once its root is gone.
//!
//! Work spawned by root destruction participates in shutdown. Each worker keeps
//! TLS installed while destroying tasks, draining retained writes, syncs, and
//! resizes, retiring cancellations, and running deferred callbacks. Native
//! thread-local destruction on dedicated threads can follow registration release.
//!
//! ## Failures
//!
//! A pool worker that fails sends the failure to the runner's pool failure
//! channel, then wakes worker zero's root, which takes the failure before its
//! next poll and unwinds with it, whether or not task panics are caught. A
//! worker that fails while the pool runs reports before its cleanup, since
//! cleanup waits for the pool to close, which needs the root to end. The
//! channel outlives the root, so a failure after the root completes is taken
//! once the pool is joined. Only the first failure is delivered.

use super::{
    engine::{
        deferred::Deferred,
        mailbox::{Mailbox, Message},
        park::{Parker, Wait},
    },
    panics::{Panic, Panics},
    placement::{
        Charge, CpuSet, Entry, Homes, Placement, Planned, RayonPlan, honored_by,
        inherited_parallelism, widened,
    },
    sched::{
        idle::{MAX_WORKERS, Searcher},
        local::{Local, Role, RootWaker, Scope, Service, Snapshot},
        pool::{Pick, Pool, Shift},
        task::{AfterPoll, Runnable, Task, with_root_poll},
        tasks::Tasks,
        timers::Sleep,
    },
    spinner::{Config as SpinnerConfig, Spinner},
    wheel::{InstantExt as _, MAX_TIMEOUT},
};
#[cfg(feature = "external")]
use crate::Pacer;
use crate::{
    BlobLayout, BlobVersion, Clock, Error, Execution, Handle, METRICS_PREFIX, Name, Removal,
    SinkOf, Spawner as _, StreamOf, Supervisor as _, child_label,
    network::{
        iouring::{Config as NetworkConfig, Network},
        metered::Network as MeteredNetwork,
    },
    prefixed_name,
    process::metered::Metrics as ProcessMetrics,
    signal::Signal,
    storage::{
        iouring::{Config as StorageConfig, Storage},
        metered::Storage as MeteredStorage,
    },
    telemetry::metrics::{
        CounterFamily, Gauge, GaugeFamily, GaugeValue, Metric, Register, Registered, Registry,
        add_attribute, raw, task::Label, validate_label,
    },
    utils::{self, FactoryGuard, MetricHandle, Panicker, signal::Stopper, supervision::Tree},
};
use commonware_macros::select;
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_utils::{
    sync::{Condvar, Mutex},
    sys_rng,
};
use governor::clock::{Clock as GClock, ReasonablyRealtime};
use rand_core::{Rng, TryCryptoRng, TryRng};
use std::{
    cell::RefCell,
    convert::Infallible,
    env,
    future::{Future, poll_fn},
    mem,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    num::NonZeroUsize,
    ops::RangeInclusive,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::PathBuf,
    pin::{Pin, pin},
    rc::Rc,
    sync::{Arc, mpsc},
    task::{Context as TaskContext, Poll, Waker},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};
use tracing::{debug, warn};

/// Maximum task polls or mailbox messages processed before yielding to other work.
const BATCH_SIZE: usize = 64;

/// Time a pool worker aims to spend between two service passes, so its timers
/// and I/O completions, served by those passes, wait about as long behind long
/// polls as behind short ones.
///
/// A batch that its limit ends, its paced size or the deadline cap below, is
/// timed from the service pass before it to the pass after it, by the time
/// samples those passes take anyway, so it reads no clock of its own. The time
/// per poll it gives therefore includes the turn's service pass, root poll,
/// messages and callbacks. The size is set so that the next turn lasts about
/// this long, and stays between one poll and [`BATCH_SIZE`]: any timed batch
/// can shrink it at once, and only one that polled its full size can grow it,
/// at most twofold. Polls short enough to fill a batch within this time keep
/// [`BATCH_SIZE`]. The size cannot tell the turn's other work from its polls,
/// so while a turn's service pass or callbacks alone take about this long or
/// more, the batch shrinks to a few polls, and to one once they take twice as
/// long, which keeps the passes as close as that work allows. A batch that
/// ends before its limit because the run queue emptied or the backlog slice
/// ran out is not timed and changes nothing, while one whose last poll also
/// used up the slice is timed. Nor is the first batch after an idle wait,
/// which follows no pass: the wait leaves the time unread until the next pass,
/// as it does for sleeps.
///
/// Only a service pass fires a sleep, so a batch also ends about when the
/// worker's earliest sleep or request deadline comes due: its polls are capped
/// at those that fit between the latest pass and that deadline, at the time per
/// poll of the latest timed batch, capped or not, so a worker whose every batch
/// the cap ends still follows its polls' length. Without the cap a sleep that
/// comes due just after a pass waits a whole batch, and a task that sleeps
/// again right after each wake, for a period that is a multiple of the turn's
/// length, comes due just after a pass every time. The cap reads no clock. It
/// takes the cached deadline bounds at the batch's start, which can be early,
/// costing an extra pass, and do not see a sleep or request registered during
/// the batch. It stays off until a batch has been timed, and for the first
/// batch after an idle wait.
const BATCH_TIME: Duration = Duration::from_micros(500);

/// Polling time after which a pool worker whose latest service pass left work
/// behind ends its batch of task polls.
///
/// A service pass gives request deadlines and the worker's sleeps separate
/// expiry budgets of [`BUDGET`] each. A pool worker limits its own sleep fires
/// to its run queue's room, clamped to at least one and at most one budget.
/// This lets expiry progress even if the queue stays full, while limiting
/// bursts that could overflow the queue and export a recently requeued task to
/// the global queue. Wakes from completed requests or from rescuing a peer can
/// add to the burst.
///
/// Later sleeps can spend the budget on refiles without waking anything.
/// Remaining due sleeps wait for another pass and fire in the wheel's order
/// (see [`super::sched::timers`]). When the expiry sample reaches their
/// deadlines, a task multiplexing sleeps can complete them on repoll before
/// their registrations fire. Request deadlines and rescue of a peer's sleeps
/// use their full expiry budgets without a separate fire cap.
///
/// Between two passes the worker polls a batch paced to about [`BATCH_TIME`],
/// so with long polls a batch would hold each further budget back by several
/// of them. While the latest pass left work behind (see
/// [`Worker::backlog`]), the worker also checks the time after each poll and
/// ends the batch once this slice has passed and its run queue has room, so the
/// next pass follows after about one slice and one poll, plus the root poll and
/// callbacks of the turn. A pass into a full run queue could fire only one
/// sleep, whose wake would overflow the queue. A budget's pass is short next to
/// the slice, so tasks keep most of the worker while a backlog drains. A batch
/// still ends earlier at its paced size, at the deadline cap or at an empty
/// queue.
///
/// [`BUDGET`]: super::wheel::BUDGET
const BACKLOG_SLICE: Duration = Duration::from_micros(50);

/// Pinned future polled as a dedicated worker's root, or the runner's service
/// task before it becomes a [`Task`].
type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Configuration for the native io_uring runtime.
///
/// A pool of [`Self::with_worker_threads`] workers polls ordinary tasks, the
/// first on the thread calling [`crate::Runner::start`]. Tasks marked dedicated
/// or blocking each receive a fresh thread and io_uring ring. Shutdown
/// completes retained writes, syncs, and resizes without a configured time limit.
/// [`Self::with_placement`] chooses where pool workers and strategies run.
#[derive(Clone)]
pub struct Config {
    /// Pool workers, including the calling thread.
    worker_threads: usize,
    /// A busy pool worker looks at the global queue first at most every Nth
    /// poll, defaulting to 31.
    global_queue_interval: u32,
    /// SQ entries of each worker's ring, defaulting to 1024, or 128 in tests.
    ring_size: u32,
    /// Storage operations each worker keeps in flight, defaulting to 1024.
    storage_queue_depth: u32,
    /// Idle spinning policy, shared by all workers.
    idle_spinner: SpinnerConfig,
    /// Stack size for pool, dedicated worker, and Rayon threads.
    thread_stack_size: usize,
    /// Whether spawned-task panics and dedicated worker failures are caught.
    /// Task-disposal panics during worker execution are contained with either setting.
    catch_panics: bool,
    /// Base directory held while storage resources or requests remain alive.
    storage_directory: PathBuf,
    /// Accepted blob layouts, defaulting to the complete supported range.
    storage_blob_layouts: RangeInclusive<BlobLayout>,
    /// Optional TCP_NODELAY override, defaulting to Some(true).
    tcp_nodelay: Option<bool>,
    /// Request immediate reset on socket close, defaulting to true.
    zero_linger: bool,
    /// Whole-call outbound connection deadline, defaulting to 10 seconds.
    connect_timeout: Duration,
    /// Whole-call send and receive deadline, defaulting to 60 seconds.
    read_write_timeout: Duration,
    /// Network receive buffering capacity, defaulting to 64 KiB.
    read_buffer_size: usize,
    /// Where pool workers and strategies run, defaulting to inherited masks.
    placement: Placement,
    /// Whether [`Self::with_worker_threads`] set the worker count, which a
    /// planned runner then keeps.
    worker_threads_set: bool,
}

impl Config {
    /// Return the default runtime configuration with a generated temporary directory.
    pub fn new() -> Self {
        let suffix = sys_rng().next_u64();

        Self {
            worker_threads: 2,
            global_queue_interval: 31,
            ring_size: if cfg!(test) { 128 } else { 1024 },
            storage_queue_depth: 1024,
            idle_spinner: SpinnerConfig::default(),
            thread_stack_size: utils::thread::system_thread_stack_size(),
            catch_panics: false,
            storage_directory: env::temp_dir().join(format!("commonware_iouring_runtime_{suffix}")),
            storage_blob_layouts: BlobLayout::ALL,
            tcp_nodelay: Some(true),
            zero_linger: true,
            connect_timeout: Duration::from_secs(10),
            read_write_timeout: Duration::from_secs(60),
            read_buffer_size: 64 * 1024,
            placement: Placement::Inherit,
            worker_threads_set: false,
        }
    }

    /// Set the number of pool workers, including the calling thread. Defaults
    /// to 2, or under [`Placement::Auto`] to the count the runner plans and
    /// under [`Placement::Manual`] to the count of its worker homes.
    ///
    /// Must be between 1 and 64. Each worker has its own io_uring ring.
    /// Dedicated and blocking threads are additional to this count.
    pub const fn with_worker_threads(mut self, workers: usize) -> Self {
        self.worker_threads = workers;
        self.worker_threads_set = true;
        self
    }

    /// Choose where pool workers and the strategies
    /// [`crate::Strategizer::strategy`] builds run. Defaults to
    /// [`Placement::Inherit`], under which the runner writes no CPU affinity
    /// mask.
    ///
    /// With [`Placement::Auto`], the runner plans at start, from the physical
    /// cores the calling thread may use, the worker count (unless
    /// [`Self::with_worker_threads`] sets it), the default strategy
    /// parallelism, and the last-level cache domains of both. See
    /// [CPU Placement](crate::iouring#cpu-placement).
    ///
    /// # Panics
    ///
    /// [`crate::Runner::start`] panics on a runtime share that is not between 0
    /// and 1, on manual worker homes that list no worker or more than 64, on a
    /// manual home that lists no CPU or a CPU a mask cannot hold, on manual
    /// strategy widths whose sum overflows a `usize`, on a worker count set
    /// with [`Self::with_worker_threads`] that differs from the manual worker
    /// homes, and, under manual placement, when the calling thread's mask
    /// cannot be read, a home lies outside it, or the kernel refuses a worker's
    /// home.
    pub fn with_placement(mut self, placement: Placement) -> Self {
        self.placement = placement;
        self
    }

    /// Set how often a busy pool worker looks at the global queue first: at
    /// most every `interval`th poll. Defaults to 31.
    ///
    /// A worker whose polls are long looks sooner, about every 200 us of
    /// polling but at most every other poll, so global work waits about as long
    /// behind long polls as behind short ones. An interval of 2 or less is not
    /// paced.
    ///
    /// Must be nonzero. A smaller interval starts tasks in the global queue
    /// sooner at the cost of more synchronization. At 1, a busy worker checks
    /// the global queue before every poll and polls its own queued tasks only
    /// while the global queue is empty.
    pub const fn with_global_queue_interval(mut self, interval: u32) -> Self {
        self.global_queue_interval = interval;
        self
    }

    /// Set the SQ size of each worker's io_uring ring, rounded up to a power of
    /// two. Defaults to 1024.
    ///
    /// Must be nonzero and round to at most 32,768. This bounds the requests
    /// one submission passes to the kernel, not the requests in flight.
    /// Network requests in flight are unbounded, like the tasks that await
    /// them, and storage requests follow [`Self::with_storage_queue_depth`].
    /// The CQ has twice as many entries as the SQ. Completions beyond its
    /// capacity wait in a kernel overflow list, whose entries are small
    /// kernel allocations charged to the memory cgroup. If an allocation
    /// fails, the kernel drops the completion and the worker fails. Cleanup
    /// cannot then retire the requests still in flight, so the process
    /// aborts rather than free memory the kernel may still write.
    pub const fn with_ring_size(mut self, size: u32) -> Self {
        self.ring_size = size;
        self
    }

    /// Set how many storage operations (reads, writes, syncs, and resizes)
    /// each worker keeps in flight. Defaults to 1024.
    ///
    /// Must be nonzero. Further storage operations wait in their worker, in
    /// order, until one in flight completes, while network operations keep
    /// reaching the kernel. Set this near the storage device's queue depth.
    /// Requests beyond the depth a device accepts make the kernel retry them on
    /// its own worker threads at extra CPU cost, and many devices reach full
    /// throughput at a lower depth. Each worker applies the limit on its own,
    /// so busy workers together can keep more operations in flight.
    pub const fn with_storage_queue_depth(mut self, depth: u32) -> Self {
        self.storage_queue_depth = depth;
        self
    }

    /// Set idle spinning policy. Use [`SpinnerConfig::disabled`] to disable it.
    pub const fn with_idle_spinner(mut self, config: SpinnerConfig) -> Self {
        self.idle_spinner = config;
        self
    }

    /// Set the stack size of pool, dedicated worker, and Rayon threads. Worker
    /// zero runs on the calling thread and keeps its stack.
    pub const fn with_thread_stack_size(mut self, size: usize) -> Self {
        self.thread_stack_size = size;
        self
    }

    /// Set whether spawned-task panics and dedicated worker failures are caught.
    ///
    /// Caught failures are logged without interrupting the root. Propagated
    /// failures are observed only while the root is executing. A failure of a
    /// pool worker itself, such as an io_uring error, fails the runner with
    /// either setting. It interrupts the root while the root runs, and
    /// otherwise the runner resumes it after shutdown.
    ///
    /// A worker that fails to start, for example because its io_uring ring
    /// cannot be created, reports the error through the panic hook. With
    /// `panic = "abort"`, such a failure aborts the process with either
    /// setting, like a failure to spawn the worker's thread.
    ///
    /// During worker execution, cancellation-time and task-disposal panics
    /// escaping the user-poll wrapper are contained with either setting. An
    /// unpublished result may resolve to [`Error::Closed`], while an
    /// already-published result remains available.
    /// Task factories execute synchronously and propagate panics to their caller.
    pub const fn with_catch_panics(mut self, catch: bool) -> Self {
        self.catch_panics = catch;
        self
    }

    /// Set the outbound connection timeout, including queueing and retries.
    ///
    /// Must be nonzero and no greater than 30 years. Expiry requires the
    /// owning worker to serve the connection attempt.
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the send and receive timeout, including queueing and partial progress.
    ///
    /// Must be nonzero and no greater than 30 years. Expiry requires the
    /// owning worker to serve the operation.
    pub const fn with_read_write_timeout(mut self, timeout: Duration) -> Self {
        self.read_write_timeout = timeout;
        self
    }

    /// Set the best-effort TCP_NODELAY override. None leaves the system default.
    pub const fn with_tcp_nodelay(mut self, enabled: Option<bool>) -> Self {
        self.tcp_nodelay = enabled;
        self
    }

    /// Set whether sockets request zero linger when configured.
    pub const fn with_zero_linger(mut self, enabled: bool) -> Self {
        self.zero_linger = enabled;
        self
    }

    /// Set the network receive buffer size in bytes.
    pub const fn with_read_buffer_size(mut self, size: usize) -> Self {
        self.read_buffer_size = size;
        self
    }

    /// Set the storage directory, created and held when the runner starts.
    pub fn with_storage_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.storage_directory = directory.into();
        self
    }

    /// Set the blob layouts accepted by storage.
    ///
    /// New blobs use the latest layout in this range. Existing blobs outside
    /// it fail to open with [`crate::Error::BlobLayoutMismatch`]. Restrict the
    /// range to what a rollback target can read before first opening storage.
    ///
    /// # Panics
    ///
    /// Panics if `layouts` is empty.
    pub fn with_storage_blob_layouts(mut self, layouts: RangeInclusive<BlobLayout>) -> Self {
        assert!(
            !layouts.is_empty(),
            "storage blob layouts must be non-empty"
        );
        self.storage_blob_layouts = layouts;
        self
    }

    /// Return the configured number of pool workers, including the calling
    /// thread. A planned placement can replace it at start: see
    /// [`Context::worker_threads`] for the count a runner uses.
    pub const fn worker_threads(&self) -> usize {
        self.worker_threads
    }

    /// Return how often a busy pool worker looks at the global queue first:
    /// at most every Nth poll.
    pub const fn global_queue_interval(&self) -> u32 {
        self.global_queue_interval
    }

    /// Return the SQ size of each worker's io_uring ring.
    pub const fn ring_size(&self) -> u32 {
        self.ring_size
    }

    /// Return how many storage operations each worker keeps in flight.
    pub const fn storage_queue_depth(&self) -> u32 {
        self.storage_queue_depth
    }

    /// Return where pool workers and strategies run.
    pub const fn placement(&self) -> &Placement {
        &self.placement
    }

    /// Return per-worker idle spinning configuration.
    pub const fn idle_spinner(&self) -> &SpinnerConfig {
        &self.idle_spinner
    }

    /// Return the configured pool, dedicated worker, and Rayon thread stack size.
    pub const fn thread_stack_size(&self) -> usize {
        self.thread_stack_size
    }

    /// Return whether spawned-task panics and dedicated worker failures are caught.
    pub const fn catch_panics(&self) -> bool {
        self.catch_panics
    }

    /// Return the whole-call outbound connection timeout.
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Return the whole-call send and receive timeout.
    pub const fn read_write_timeout(&self) -> Duration {
        self.read_write_timeout
    }

    /// Return the TCP_NODELAY override.
    pub const fn tcp_nodelay(&self) -> Option<bool> {
        self.tcp_nodelay
    }

    /// Return whether sockets request zero linger.
    pub const fn zero_linger(&self) -> bool {
        self.zero_linger
    }

    /// Return the network receive buffer size.
    pub const fn read_buffer_size(&self) -> usize {
        self.read_buffer_size
    }

    /// Return the storage directory retained by the runtime's storage resources.
    pub const fn storage_directory(&self) -> &PathBuf {
        &self.storage_directory
    }

    /// Return the accepted blob layout range.
    pub const fn storage_blob_layouts(&self) -> &RangeInclusive<BlobLayout> {
        &self.storage_blob_layouts
    }

    /// Validate and normalize settings before acquiring any startup resources.
    fn validate(&mut self) {
        assert!(
            (1..=MAX_WORKERS).contains(&self.worker_threads),
            "worker threads ({}) must be between 1 and {MAX_WORKERS}",
            self.worker_threads,
        );
        self.placement.validate();
        if let Some(homes) = self.placement.manual_workers()
            && self.worker_threads_set
        {
            assert_eq!(
                homes, self.worker_threads,
                "worker threads ({}) must match the manual worker homes ({homes})",
                self.worker_threads,
            );
        }
        assert!(
            self.global_queue_interval != 0,
            "global queue interval must be nonzero"
        );
        assert!(self.ring_size != 0, "ring size must be nonzero");
        self.ring_size = self
            .ring_size
            .checked_next_power_of_two()
            .expect("ring size overflow");
        assert!(self.ring_size <= 32_768, "ring size exceeds 32768");
        assert!(
            self.storage_queue_depth != 0,
            "storage queue depth must be nonzero"
        );
        assert!(
            self.idle_spinner.budget_us <= self.idle_spinner.max_budget_us,
            "spinner budget_us ({}) must not exceed max_budget_us ({})",
            self.idle_spinner.budget_us,
            self.idle_spinner.max_budget_us,
        );
        assert!(
            !self.storage_blob_layouts.is_empty(),
            "storage blob layouts must be non-empty"
        );
        assert!(
            !self.connect_timeout.is_zero(),
            "connect timeout must be nonzero"
        );
        assert!(
            !self.read_write_timeout.is_zero(),
            "read/write timeout must be nonzero"
        );
        assert!(
            self.connect_timeout.max(self.read_write_timeout) <= MAX_TIMEOUT,
            "network timeouts must be at most 30 years"
        );
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// Task counters shared by all workers in one runner.
struct TaskMetrics {
    /// Number of tasks created, including rejected spawns.
    tasks_spawned: CounterFamily<Label>,
    /// Number of tasks that have not completed or been aborted.
    tasks_running: GaugeFamily<Label>,
}

impl TaskMetrics {
    /// Register task families beneath the runtime metrics namespace.
    fn new(registry: &mut impl Register) -> Self {
        Self {
            tasks_spawned: registry.register(
                "tasks_spawned",
                "Total number of tasks spawned",
                raw::Family::default(),
            ),
            tasks_running: registry.register(
                "tasks_running",
                "Number of tasks currently running",
                raw::Family::default(),
            ),
        }
    }
}

/// Registration and cleanup barrier for dedicated workers.
#[derive(Default)]
struct Workers {
    /// Registration gate and count protected by the same lock.
    state: Mutex<WorkerCount>,
    /// Notify shutdown when the last registered worker finishes cleanup.
    idle: Condvar,
}

/// Dedicated workers that shutdown must still wait for.
#[derive(Default)]
struct WorkerCount {
    /// Whether shutdown has stopped accepting new workers.
    closed: bool,
    /// Accepted workers whose factories, execution, or cleanup have not finished.
    active: usize,
}

impl Workers {
    /// Reserve a worker before its factory runs, unless registration has closed.
    fn reserve(self: &Arc<Self>) -> Option<ActiveWorker> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }

        // Closing registration under this same lock cannot miss an accepted launch.
        state.active += 1;
        Some(ActiveWorker(self.clone()))
    }

    /// Stop accepting workers while retaining every existing registration.
    fn close(&self) {
        self.state.lock().closed = true;
    }

    /// Wait until every accepted worker has finished runtime cleanup.
    /// Call after [`Self::close`] so no new reservation can extend the count.
    fn wait(&self) {
        let mut state = self.state.lock();
        while state.active != 0 {
            self.idle.wait(&mut state);
        }
    }
}

/// Count an accepted worker until its runtime cleanup finishes.
///
/// Retains only [`Workers`], allowing Shared and its storage hold to be released
/// before the worker count reaches zero.
struct ActiveWorker(
    /// Registry whose active count includes this reservation.
    Arc<Workers>,
);

impl Drop for ActiveWorker {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.active -= 1;
        if state.active == 0 {
            self.0.idle.notify_all();
        }
        drop(state);

        #[cfg(test)]
        tests::after_release(&self.0);
    }
}

/// Runner-wide services shared by pool and dedicated workers.
pub struct Shared {
    /// Validated configuration, immutable after startup.
    pub cfg: Config,
    /// Scheduling state of the pool workers.
    pub pool: Arc<Pool>,
    /// User-visible metrics registry.
    registry: Registry,
    /// Task counters and running gauges.
    metrics: TaskMetrics,
    /// Aggregate active requests, updated with each worker's own count delta.
    pending_operations: Gauge,
    /// Stop signal and acknowledgement state.
    shutdown: Mutex<Stopper>,
    /// User task panic policy and root notification.
    panicker: Panicker,
    /// Synchronized creation and closure of dedicated workers.
    workers: Arc<Workers>,
    /// Every live ordinary task, retained so the pool workers' cleanup can
    /// drop its future.
    tasks: Tasks,
    /// Metered storage with its metadata lock and directory hold.
    storage: MeteredStorage<Storage>,
    /// Metered native socket adapter.
    network: MeteredNetwork<Network>,
    /// The mask of the thread that started a planned runner, which its
    /// strategies and dedicated and blocking threads start with, or `None`
    /// under [`Placement::Inherit`] or when the mask cannot be read.
    start: Option<CpuSet>,
    /// The pool workers' homes, or `None` when no worker mask is written.
    placement: Option<Homes>,
    /// The groups of the strategies a planned runner builds, or `None` under
    /// [`Placement::Inherit`].
    rayon: Option<RayonPlan>,
}

/// Task and runtime ownership transferred to a dedicated worker's thread.
///
/// Field order destroys a rejected task and Shared before the reservation is released.
struct Launch {
    /// Task to execute, or destroy if thread creation fails.
    task: BoxedTask,
    /// Runtime services retained until execution and cleanup finish.
    shared: Arc<Shared>,
    /// Registration released after the preceding owners are destroyed.
    active: ActiveWorker,
}

impl Shared {
    /// Transfer a reserved worker's task and its cleanup responsibility to a new thread.
    fn launch(self: &Arc<Self>, task: BoxedTask, active: ActiveWorker) {
        let payload = Launch {
            task,
            shared: self.clone(),
            active,
        };

        #[cfg(test)]
        let payload = tests::before_launch(payload);

        // A planned runner's thread takes the runner's starting mask rather
        // than the mask of the thread that spawns it. If the kernel refuses,
        // it keeps the spawner's mask.
        let mask = self.start;
        utils::thread::spawn(self.cfg.thread_stack_size, move || {
            if let Some(mask) = mask
                && CpuSet::current() != Some(mask)
            {
                mask.apply();
            }
            Worker::run_task(payload)
        });
    }
}

/// Runtime capabilities and supervision context for the current task.
///
/// Ordinary children run on the pool, including those spawned by dedicated and
/// blocking tasks. Task factories run on their caller, while ordinary futures
/// run on the pool and can move between its workers, as can resources and
/// pending I/O and sleep futures. Registrations stay on their original worker.
/// Closing that worker causes unresolved I/O futures to fail and unresolved
/// sleeps to panic when polled before their deadline. Pool workers close only
/// at shutdown, after every pool task has been dropped, while dedicated and
/// blocking tasks may still run. Detached sync completion handles can be
/// awaited on any thread.
pub struct Context {
    /// User-facing task and metric namespace.
    name: String,
    /// Validated metric attributes inherited by children.
    attributes: Vec<(String, String)>,
    /// Shared services and runner-wide lifecycle state.
    shared: Arc<Shared>,
    /// This context's node in the mandatory supervision tree.
    tree: Arc<Tree>,
    /// Placement requested for the next consumed spawn.
    execution: Execution,
}

impl Context {
    /// Access shared task metric families for the common spawn helper.
    fn metrics(&self) -> &TaskMetrics {
        &self.shared.metrics
    }

    /// Builds a strategy of `parallelism` workers from `builder`, which must
    /// have that worker count. A planned runner gives it the planned groups,
    /// scaled to `parallelism`, and builds it under the starting mask whichever
    /// thread builds it, so its groups see every CPU the runner was given. It
    /// then requests the calling thread's own mask back, also when the build
    /// panics. A pool worker of this runner that the kernel does not let back
    /// into its home is handled as a refused home. Another thread logs a
    /// warning, and its mask may stay changed. Otherwise the strategy groups
    /// its workers from the calling thread's mask.
    ///
    /// # Panics
    ///
    /// Panics when the Rayon pool fails to build. Panics when the CPUs of a
    /// manual strategy group it builds lie outside the mask the calling thread
    /// holds for the build, which is the starting mask unless the kernel
    /// refuses or narrows it, or when that mask cannot be read and a manual
    /// group lists CPUs, since the strategy would narrow the group to CPUs it
    /// was not given. Panics as well under [`Placement::Manual`] when the
    /// calling thread is a pool worker that the kernel does not let back into
    /// its home after the build. That panic replaces a panic of the build,
    /// which the panic hook has already reported. Under [`Placement::Auto`],
    /// the build's panic resumes after the refused home is handled.
    fn strategy_with(&self, parallelism: NonZeroUsize, builder: ThreadPoolBuilder) -> Rayon {
        let Some(rayon) = &self.shared.rayon else {
            return Rayon::new(builder).expect("the io_uring Rayon thread pool must build");
        };
        let plan = rayon.plan(parallelism);
        let Some(start) = self.shared.start else {
            return Rayon::with_plan(builder, plan)
                .expect("the io_uring Rayon thread pool must build");
        };
        let before = CpuSet::current();

        // A panic of the build is carried past the restore, so the thread's
        // return is checked before it resumes.
        let built = widened(start, |established| {
            catch_unwind(AssertUnwindSafe(|| {
                let mask = CpuSet::current();
                assert!(
                    established || honored_by(&plan, mask),
                    "manual strategy groups need the runner's starting mask, which this \
                     thread, on {mask:?}, cannot take"
                );
                Rayon::with_plan(builder, plan).expect("the io_uring Rayon thread pool must build")
            }))
        });

        // The kernel can refuse or narrow the write that returns the thread.
        // A manual runner's refused home panics here, in place of any panic of
        // the build.
        let after = CpuSet::current();
        if after != before {
            let worker =
                Local::current().and_then(|local| local.borrow().index_in(&self.shared.pool));
            match (worker, &self.shared.placement) {
                (Some(index), Some(placement)) => {
                    if placement.verify(index as usize) == Entry::Refused {
                        refused(&self.shared, index);
                    }
                }
                _ => warn!(
                    ?before,
                    ?after,
                    "a thread that built a strategy did not get its mask back"
                ),
            }
        }
        built.unwrap_or_else(|panic| resume_unwind(panic))
    }

    /// Builds a new strategy of [`Self::strategy_parallelism`] workers, as
    /// [`crate::Strategizer::strategy`] does.
    pub fn strategy_auto(&self) -> Rayon {
        crate::Strategizer::strategy(self, self.strategy_parallelism())
    }

    /// The runner's pool workers, worker zero included: the configured count,
    /// or the count a planned placement chose.
    pub fn worker_threads(&self) -> usize {
        self.shared.cfg.worker_threads
    }

    /// The default strategy parallelism: the planned one, or under
    /// [`Placement::Inherit`] the cores of the calling thread's mask that the
    /// pool workers leave, at least one.
    pub fn strategy_parallelism(&self) -> NonZeroUsize {
        self.shared.rayon.as_ref().map_or_else(
            || inherited_parallelism(self.shared.cfg.worker_threads),
            RayonPlan::parallelism,
        )
    }
}

impl crate::Spawner for Context {
    fn dedicated(mut self) -> Self {
        self.execution = Execution::Dedicated;
        self
    }

    fn shared(mut self, blocking: bool) -> Self {
        self.execution = Execution::Shared(blocking);
        self
    }

    fn spawn<F, Fut, T>(mut self, f: F) -> Handle<T>
    where
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let (_, metric) = spawn_metrics!(self);
        let parent = self.tree.clone();
        let execution = self.execution;

        // Placement applies to this spawn. Children start with ordinary placement.
        self.execution = Execution::default();
        let (child, aborted) = Tree::child(&parent);
        if aborted {
            return Handle::closed(metric);
        }

        self.tree = child;
        let shared = self.shared.clone();

        // Dedicated and blocking spawns reserve a dedicated worker before the
        // factory runs, so shutdown waits for them. Ordinary spawns only check
        // that the task set still accepts tasks.
        let reservation = if matches!(execution, Execution::Dedicated | Execution::Shared(true)) {
            let Some(reservation) = shared.workers.reserve() else {
                return Handle::closed(metric);
            };
            Some(reservation)
        } else {
            if shared.tasks.is_closed() {
                return Handle::closed(metric);
            }
            None
        };

        // User construction runs on the caller with no runtime borrow or lock.
        // A reserved dedicated worker remains counted through construction and
        // launch, including when the factory unwinds or shutdown closes the
        // registry.
        let guard = FactoryGuard::new(&parent, metric);
        let future = f(self);

        // The execution wrapper takes over cleanup once the factory returns.
        let (future, handle) = Handle::init(
            future,
            guard.disarm(),
            shared.panicker.clone(),
            parent.clone(),
        );

        // A dedicated worker polls the future as its root. An ordinary spawn
        // becomes a task of the pool.
        if let Some(reservation) = reservation {
            shared.launch(Box::pin(future), reservation);
        } else if let Err(task) =
            Task::register(future, &shared.tasks, Arc::downgrade(&shared.pool))
        {
            // Rejection after closure follows the caller's panic boundary.
            // Cancel descendants and finish metrics before destroying captures.
            parent.abort();
            task.clear();
        }
        handle
    }

    async fn stop(self, value: i32, timeout: Option<Duration>) -> Result<(), Error> {
        let resolved = self.shared.shutdown.lock().stop(value);
        let timeout = timeout.map_or_else(
            || futures::future::Either::Right(futures::future::pending()),
            |duration| futures::future::Either::Left(self.sleep(duration)),
        );
        select! {
            result = resolved => result.map_err(|_| Error::Closed),
            _ = timeout => Err(Error::Timeout),
        }
    }

    fn stopped(&self) -> Signal {
        self.shared.shutdown.lock().stopped()
    }
}

impl crate::Strategizer for Context {
    fn strategy(&self, parallelism: NonZeroUsize) -> Rayon {
        self.strategy_with(
            parallelism,
            ThreadPoolBuilder::new(parallelism).stack_size(self.shared.cfg.thread_stack_size),
        )
    }
}

impl crate::Supervisor for Context {
    fn child(&self, label: &'static str) -> Self {
        let (tree, _) = Tree::child(&self.tree);
        Self {
            name: child_label(&self.name, label),
            attributes: self.attributes.clone(),
            shared: self.shared.clone(),
            tree,
            execution: Execution::default(),
        }
    }

    fn with_attribute(mut self, key: &'static str, value: impl std::fmt::Display) -> Self {
        validate_label(key);
        add_attribute(&mut self.attributes, key, value);
        self
    }

    fn name(&self) -> Name {
        Name {
            label: self.name.clone(),
            attributes: self.attributes.clone(),
        }
    }
}

impl crate::Metrics for Context {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(
        &self,
        name: N,
        help: H,
        metric: M,
    ) -> Registered<M> {
        self.shared.registry.register(
            prefixed_name(&self.name, &name.into()),
            help.into(),
            self.attributes.clone(),
            Arc::new(metric),
        )
    }

    fn encode(&self) -> String {
        self.shared.registry.encode()
    }
}

impl Clock for Context {
    fn current(&self) -> SystemTime {
        SystemTime::now()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static + use<> {
        Sleep::new(duration)
    }

    fn sleep_until(
        &self,
        deadline: SystemTime,
    ) -> impl Future<Output = ()> + Send + 'static + use<> {
        Sleep::until(deadline)
    }
}

#[cfg(feature = "external")]
impl Pacer for Context {
    fn pace<'a, F, T>(
        &'a self,
        _latency: Duration,
        future: F,
    ) -> impl Future<Output = T> + Send + 'a
    where
        F: Future<Output = T> + Send + 'a,
        T: Send + 'a,
    {
        future
    }
}

impl GClock for Context {
    type Instant = SystemTime;

    fn now(&self) -> Self::Instant {
        self.current()
    }
}

impl ReasonablyRealtime for Context {}

impl crate::Network for Context {
    type Listener = <MeteredNetwork<Network> as crate::Network>::Listener;

    async fn bind(&self, socket: SocketAddr) -> Result<Self::Listener, Error> {
        self.shared.network.bind(socket).await
    }

    async fn dial(&self, socket: SocketAddr) -> Result<(SinkOf<Self>, StreamOf<Self>), Error> {
        self.shared.network.dial(socket).await
    }
}

impl crate::Resolver for Context {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, Error> {
        let host = host.to_owned();
        self.child("resolver")
            .shared(true)
            .spawn(move |_| async move {
                (host.as_str(), 0)
                    .to_socket_addrs()
                    .map(|addresses| addresses.map(|address| address.ip()).collect())
                    .map_err(|error| Error::ResolveFailed(error.to_string()))
            })
            .await
            .map_err(|error| Error::ResolveFailed(error.to_string()))?
    }
}

impl TryRng for Context {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(sys_rng().next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(sys_rng().next_u64())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        sys_rng().fill_bytes(dest);
        Ok(())
    }
}

impl TryCryptoRng for Context {}

impl crate::Storage for Context {
    type Blob = <MeteredStorage<Storage> as crate::Storage>::Blob;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        self.shared
            .storage
            .open_versioned(partition, name, versions)
            .await
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.shared.storage.remove(partition, name).await
    }

    async fn start_remove_many(
        &self,
        removals: Vec<(String, Vec<u8>)>,
        after: Option<Removal>,
    ) -> Removal {
        self.shared.storage.start_remove_many(removals, after).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.shared.storage.scan(partition).await
    }
}

/// Abort if cleanup exits before kernel-visible resources can be released.
/// Forget this guard only after all outstanding operations have retired.
struct RetirementGuard;

impl Drop for RetirementGuard {
    fn drop(&mut self) {
        std::process::abort();
    }
}

/// Execute one thread's tasks and own its state through shutdown.
///
/// Constructed before installing TLS so unwinding always has a cleanup owner.
/// Keeps callback execution outside [`Local`] borrows and retains failures until
/// all kernel-visible work has retired.
pub struct Worker {
    /// Local state retained until its driver has drained and been destroyed.
    local: Rc<RefCell<Local>>,
    /// Cleared only after local cleanup, including during an unexpected unwind.
    scope: Option<Scope>,
    /// Runner configuration, metrics, and shared adapters, released after the
    /// worker's TLS is cleared.
    shared: Arc<Shared>,
    /// Callback batch detached from Local and reused after draining.
    deferred: Deferred,
    /// First poll, infrastructure, or callback failure.
    panics: Panics,
    /// Retained mailbox batch, reversed once so bounded pops remain FIFO.
    inbox: Vec<Message>,
    /// The parker of this worker's word, the only handle that can wait on it.
    parker: Parker,
    /// Sequence of the word last observed, loaded each turn before the worker
    /// checks its sources of work, and on each pass of the cleanup loop. A wait
    /// blocks only while the word still carries it.
    seen_seq: u32,
    /// Whether the latest service pass left due sleeps or request deadlines
    /// behind because its expiry ran out of budget or of fires, left
    /// cancellations queued because its flushes ran out, or stopped draining
    /// the kernel's task work at its budget. While set, the next polling batch
    /// also ends once it has polled for [`BACKLOG_SLICE`] and the run queue has
    /// room, so the remaining due timers get their next budgeted pass without
    /// waiting for a paced batch of long polls. A pool worker limits its own
    /// sleep fires to its run queue's room, with a cap of one when the queue is
    /// full. Refiles and request deadlines still draw from the full expiry
    /// budgets. Cleared by a pass that leaves none of these behind. A pass that
    /// runs out of budget while draining a detached wheel bucket can leave its
    /// bound at or below its time with only later deadlines left to refile (see
    /// [`Wheel::bound`]), which sets this for a few more passes.
    ///
    /// [`Wheel::bound`]: super::wheel::Wheel::bound
    backlog: bool,
    /// The size and limit of this worker's batches of task polls.
    batches: Batches,
    /// This worker's share of the pending-operations gauge as last reported:
    /// the requests its driver tracked after its latest service pass or its
    /// closure.
    reported_pending: usize,
    /// False until kernel retirement and callback cleanup have finished.
    finished: bool,
}

impl Worker {
    /// Install TLS only after constructing a cleanup owner. A pool worker
    /// counts itself in the pool's shutdown barrier, and its cleanup leaves it.
    /// The worker keeps `parker`, the parker of the word its `local` driver and
    /// mailbox notify, and `shared`, the runner's state. Panics if this thread
    /// already has a worker installed.
    fn new(shared: Arc<Shared>, local: Local, parker: Parker) -> Self {
        if local.role().is_pool() {
            shared.pool.enter();
        }
        let local = Rc::new(RefCell::new(local));
        let mut worker = Self {
            local: local.clone(),
            scope: None,
            shared,
            deferred: Deferred::default(),
            panics: Panics::default(),
            inbox: Vec::new(),
            parker,
            seen_seq: 0,
            backlog: false,
            batches: Batches::new(),
            reported_pending: 0,
            finished: false,
        };
        worker.scope = Some(Scope::install(local));
        worker
    }

    /// Create a worker and drive a stack-pinned root, retaining the worker for cleanup.
    ///
    /// The worker waits through `parker`, the only handle that can wait on its
    /// word. A pool worker must receive the parker [`Pool::with_map`] created
    /// for its index, and a dedicated worker can take a fresh one.
    ///
    /// The optional service task runs alongside the root. Only worker zero,
    /// which owns the runner, closes runner-wide reservations when its root
    /// exits.
    ///
    /// Root construction, execution, and destruction share a panic boundary.
    /// A startup error goes through the panic hook once and returns as that
    /// panic's payload. Later failures are retained in the worker so the caller
    /// can cancel accepted tasks and clean up with TLS still installed.
    pub fn run<F, Fut>(
        shared: Arc<Shared>,
        role: Role,
        parker: Parker,
        build: F,
        service: Option<BoxedTask>,
    ) -> Result<(Self, Option<Fut::Output>), Panic>
    where
        F: FnOnce() -> Fut,
        Fut: Future,
    {
        // A test can inject a startup error before the ring is created.
        cfg_if::cfg_if! {
            if #[cfg(test)] {
                let fault = tests::before_startup(&shared.workers);
            } else {
                let fault: std::io::Result<()> = Ok(());
            }
        }

        let seat = match role {
            Role::Pool(index) => Some((index, shared.pool.clone(), shared.tasks.id())),
            Role::Dedicated => None,
        };

        // Raise a startup error as a panic and catch it at once, so the panic
        // hook reports it here. Callers propagate the payload with
        // resume_unwind, which skips the hook, or hand it to the panicker like
        // a task panic, so the hook reports it exactly once. Returning the
        // payload instead of unwinding drops `build` and `service` outside any
        // unwind, since their destructors may panic.
        let local = fault
            .and_then(|()| {
                Local::new(
                    &parker,
                    shared.cfg.ring_size,
                    shared.cfg.storage_queue_depth as usize,
                    seat,
                )
            })
            .map_err(|error| {
                catch_unwind(AssertUnwindSafe(|| {
                    panic!(
                        "failed to create native io_uring worker: {error} (the runtime requires Linux 7.0 or newer)"
                    )
                }))
                .expect_err("a startup error must panic")
            })?;
        let mut worker = Self::new(shared.clone(), local, parker);
        let mailbox = worker.local.borrow().mailbox().clone();

        // Register the background service as an ordinary task before constructing
        // the separately polled root.
        if let Some(service) = service
            && let Err(service) =
                Task::register(service, &shared.tasks, Arc::downgrade(&shared.pool))
        {
            worker.panics.run(|| service.clear());
        }
        let root_waker = RootWaker::new(Arc::downgrade(&mailbox)).into();

        // The catch owns the root, including when interrupted. Worker and TLS stay
        // outside it so root destruction can orphan operations or spawn more work.
        let result = catch_unwind(AssertUnwindSafe(|| {
            let root = pin!(build());

            // A pool worker's pick cadence, for the whole drive loop.
            let mut shift = role
                .is_pool()
                .then(|| Shift::new(&shared.pool, shared.cfg.global_queue_interval));
            worker.drive(root, &root_waker, shift.as_mut())
        }));
        let output = match result {
            Ok(output) => output,
            Err(panic) => {
                worker.panics.retain(panic);
                None
            }
        };

        // Include work spawned by root destruction in the shutdown barrier.
        if role.owns_runner() {
            shared.workers.close();
        }
        worker.begin_close();
        Ok((worker, output))
    }

    /// Execute a reserved task on this thread and report failures after cleanup.
    /// The caller's [`Launch`] owns the task, shared services, and worker reservation
    /// in drop order.
    fn run_task(payload: Launch) {
        // Bind the reservation first so unwinding releases it last.
        let Launch {
            active,
            shared,
            task,
        } = payload;

        let result = catch_unwind(AssertUnwindSafe(|| {
            // Startup may reject the builder without invoking it. Its captured
            // root keeps the same disposal boundary as an executing spawned task.
            let root = TaskRoot { task: Some(task) };
            let (mut worker, output) = Self::run(
                shared.clone(),
                Role::Dedicated,
                Parker::new(),
                || root,
                None,
            )?;
            worker.cleanup();
            worker.result(output)
        }));

        match result {
            Ok(Ok(())) => {}
            Ok(Err(panic)) | Err(panic) => shared.panicker.notify(panic),
        }

        // Runtime cleanup, Shared destruction, and failure publication precede
        // counter release. Native TLS destruction remains outside this boundary.
        drop(shared);
        drop(active);
    }

    /// Detach one callback batch and run it outside the local borrow.
    fn callbacks(&mut self, searcher: Option<&mut Searcher<'_>>) {
        // An empty batch runs no user code, so a searching worker keeps its
        // count rather than hand the search on.
        if !self.local.borrow().has_deferred() {
            return;
        }

        // A held count stops kicks from waking parked workers. Callbacks can
        // wake work and then wait for a peer to run it, so return the count
        // before they run.
        if let Some(searcher) = searcher {
            searcher.leave_search();
        }

        // A callback can also wait for a runnable that a steal moved here and
        // that this worker has not polled yet, which only it could reach, so
        // offer those to the other workers first. Reuse the emptied batch
        // while callbacks collect more work in Local.
        let mut local = self.local.borrow_mut();
        local.offer_stolen();
        local.swap_deferred(&mut self.deferred);
        drop(local);
        self.deferred.run(&mut self.panics);
    }

    /// Take the first failure retained so far.
    pub fn take_panic(&mut self) -> Option<Panic> {
        self.panics.take()
    }

    /// Close local registration. Worker zero also closes the task set and the
    /// pool. A dedicated worker closes its mailbox, retaining queued messages,
    /// while a pool worker keeps its mailbox open until every pool worker has
    /// finished its last poll, and [`Self::cleanup`] then closes it. Repeated
    /// calls leave the worker closed and preserve its existing inbox.
    fn begin_close(&mut self) {
        let mailbox = {
            let mut local = self.local.borrow_mut();
            let role = local.role();

            // Worker zero shuts the runner down. It first closes the task set,
            // so a spawn from then on is refused and disposed of on its caller.
            // It then closes the global queue, which releases workers waiting
            // for the pool to close. Because the set closed first, it retains
            // the task of every runnable the closed queue discards. Cleanup
            // drains the set. Closing again does nothing.
            if role.owns_runner() {
                self.shared.tasks.close();
                self.shared.pool.close();
            }
            local.begin_closing();
            if role.is_pool() {
                return;
            }
            local.mailbox().clone()
        };
        self.close_mailbox(&mailbox);
    }

    /// Close the mailbox, retaining its queued messages in the inbox.
    fn close_mailbox(&mut self, mailbox: &Mailbox) {
        let messages = mailbox.close();

        // Keep queued messages until cleanup can dispose of them outside the
        // local borrow. Shutdown only disposes of these messages, so no FIFO
        // reversal is needed here.
        self.inbox.extend(messages);
    }

    /// Cancel observers and finish all kernel-visible work before releasing TLS.
    /// Retains callback failures until cleanup finishes. An infrastructure
    /// failure before kernel retirement aborts the process through
    /// [`RetirementGuard`].
    ///
    /// A pool worker first waits for the pool to close, discards its run queue,
    /// and drains the task set, then waits for every other pool worker to
    /// finish polling and draining. Worker zero stops the other pool workers
    /// before it drains, so they reach that barrier too.
    pub fn cleanup(&mut self) {
        if self.finished {
            return;
        }

        // Protect every retirement transition, including observer removal
        // before the first drain turn, against unexpected infrastructure unwind.
        let retirement = RetirementGuard;
        self.begin_close();

        // A pool worker that stopped early, after a failure, waits for the
        // runner to close the pool, so the set it drains below is closed and
        // retains the task of every runnable it discards.
        let role = self.local.borrow().role();
        let shared = self.shared.clone();
        if role.is_pool() {
            // The drive loop withdrew this worker from the idle set and
            // returned its search count when it ended, unwinding included, so
            // no wake is spent on it and no kick waits for it here.
            shared.pool.wait_closed();
        }

        // On the runner's normal path, worker zero gets here after the
        // supervision tree is aborted, so the workers it stops destroy only
        // cancelled tasks and the runner's metrics task. Stopping them in
        // cleanup also releases the barrier below when an unwind skips the
        // runner's shutdown.
        if role.owns_runner() {
            shared.pool.stop();
        }

        if let Role::Pool(index) = role {
            // Each task is retained for teardown or already cleared, so
            // discarding its runnable runs no user code under this borrow. A
            // thief can retain runnables it took until it reaches the barrier
            // below.
            self.local.borrow_mut().ready_mut().discard();

            // Destroy futures before closing I/O so their observers can detach.
            // Clear outside local borrows and set locks. A task still polling
            // on another worker leaves destruction to that poller.
            for task in shared.tasks.drain(index as usize) {
                Panics::contain(|| task.clear());
            }

            // A task polled on one worker can hold registrations on another,
            // whose mailbox forwards their results and whose timers its sleeps
            // poll. No pool worker closes its mailbox or its timers, or drops
            // the forwards it took from its mailbox, until every pool worker
            // has drained the set and finished its last poll, so no poll finds
            // a registration's worker closed. An empty set is no such barrier,
            // since another worker may still be dropping a future.
            shared.pool.finish();

            // No pool task can run from here on, so the mailbox can close.
            let mailbox = self.local.borrow().mailbox().clone();
            self.close_mailbox(&mailbox);
        }

        // Closing the driver below subsumes queued I/O cancellations.
        // Discard queued forwarding messages so their receivers observe closure.
        // Senders can run callbacks on drop, so destroy these messages outside
        // the local borrow, and retain a panic like any deferred callback's.
        for message in self.inbox.drain(..) {
            self.panics.run(|| drop(message));
        }

        // Detach local and forwarded observers before running callbacks.
        // Admission is closed, so later I/O handle drops find no registration
        // to detach and sleeps registered here release no waker. Driver service
        // can still produce deferred work, and so can callbacks that drop
        // sleeps registered on other workers' open timers.
        let pending = self.local.borrow_mut().close_io();
        self.report_pending(pending);
        self.callbacks(None);

        // Retained writes, syncs, and resizes still need to finish. Cancelled
        // operations retain their resources until their own completion arrives.
        loop {
            // Observe before service checks permits and completions, so a wait
            // blocks only while nothing notified since.
            self.seen_seq = self.parker.observe();

            // A retained write may still be queued without an SQE in flight.
            // Service must stage that work before we consider waiting for a CQE.
            self.catch_up(None);

            let mut local = self.local.borrow_mut();

            // A callback can still drop a sleep registered on another worker's
            // open timers, releasing its waker into this batch. Run it before
            // finishing or waiting, since it may be what retained work awaits.
            if local.has_deferred() {
                continue;
            }

            if !local.has_requests() {
                break;
            }

            let deadline = local.next_deadline();

            // Parking only enters the kernel and invokes no user callbacks.
            // Keeping the driver in Local preserves the cleanup owner on unwind.
            let parked = local.park(&self.parker, self.seen_seq, deadline);
            drop(local);
            parked.expect("io_uring shutdown wait failed");
        }

        // No SQE can reference request resources now. Taking the driver checks
        // that while the guard is still armed, so a failed check aborts rather
        // than unwinding into a second cleanup. Driver destruction can unwind
        // normally, and TLS remains available until that destruction ends.
        let driver = self.local.borrow_mut().take_driver();
        mem::forget(retirement);
        self.panics.run(|| drop(driver));
        self.finished = true;
        self.scope.take();
    }

    /// Select the root result after cleanup.
    fn result<T>(&mut self, output: Option<T>) -> Result<T, Panic> {
        if let Some(panic) = self.panics.take() {
            // A failure may arrive after a successful root poll. Its output can
            // own arbitrary destructors, so preserve the first panic on disposal.
            self.panics.run(|| drop(output));
            return Err(panic);
        }

        Ok(output.expect("worker root ended without an output or failure"))
    }

    /// Apply a bounded batch of messages, taking another mailbox batch when needed.
    ///
    /// A take is due only while the mailbox's mail flag is set, which needs no
    /// lock, so pool claims and permit grants, which move the word without a
    /// message, cost no take. The turn observed the word before this check, so
    /// a batch whose flag it cannot see yet moves the word after that
    /// observation. A batch is taken only into an empty scratch, so one that
    /// starts while an earlier batch is still being applied stays in the
    /// mailbox with its flag set, and the drive loop reads the flag again
    /// before it parks.
    fn messages(&mut self, mailbox: &Arc<Mailbox>) {
        if self.inbox.is_empty() && mailbox.has_mail() && mailbox.take(&mut self.inbox) {
            // Reversing allows bounded FIFO processing without shifting the
            // remainder.
            self.inbox.reverse();
        }

        for _ in 0..BATCH_SIZE {
            let Some(message) = self.inbox.pop() else {
                break;
            };
            self.local.borrow_mut().apply(message);
        }
    }

    /// Run a service pass (see [`Local::service`]), record whether it left a
    /// backlog, report the requests still pending, time the batch before it if
    /// its limit ended it, and return whether kernel service was deferred to an
    /// idle wait.
    fn service(&mut self, defer_kernel_service: bool) -> bool {
        let Service {
            kernel_deferred,
            behind,
            pending,
            now,
        } = self.local.borrow_mut().service(defer_kernel_service);
        self.backlog = behind;
        self.report_pending(pending);
        self.batches.pass(now);
        kernel_deferred
    }

    /// Bring this worker's share of the pending-operations gauge to `pending`,
    /// the requests its driver still tracks.
    fn report_pending(&mut self, pending: usize) {
        // Other workers update the same gauge. Apply only our change, as one
        // signed delta, so their contributions remain intact. Both counts
        // convert to the gauge's width before the subtraction, so the delta is
        // the one a separate increment or decrement would apply.
        if pending != self.reported_pending {
            let delta = (pending as GaugeValue).wrapping_sub(self.reported_pending as GaugeValue);
            self.shared.pending_operations.inc_by(delta);
        }
        self.reported_pending = pending;
    }

    /// Take the next runnable to poll, as `shift` picks it: a share of the
    /// pool's global queue on a forced pick, at most
    /// [`Config::with_global_queue_interval`] calls apart (see [`Shift`]),
    /// otherwise the oldest runnable in this worker's run queue, otherwise a
    /// share of the global queue. A forced pick that a measured rate of long
    /// polls has brought forward takes only one runnable instead if this worker
    /// has peers, its run queue holds at most one runnable, and its last take
    /// moved a share. An empty global take falls back to the run queue.
    /// `shift` must be this pool worker's, and the caller must hold no Local
    /// borrow.
    // The drive loop is instantiated in the caller's crate, so the common case
    // is inlined there and the global queue sits behind a call.
    #[inline]
    #[must_use]
    fn next_runnable(&self, shift: &mut Shift<'_>) -> Option<Runnable> {
        match shift.step(|| self.local.borrow_mut().ready_mut().pop()) {
            Pick::Ready(runnable) => Some(runnable),
            Pick::Empty => None,
            Pick::Global { paced } => Self::take_global(&self.local, shift, paced),
        }
    }

    /// Take from the global queue through `shift` for a pick that is `paced` or
    /// not: a share, or only one runnable as [`Shift::take_global`] describes,
    /// falling back to the run queue, with Local borrowed only inside. `local`
    /// must be an unborrowed pool worker of `shift`'s pool.
    #[inline(never)]
    #[must_use]
    fn take_global(local: &RefCell<Local>, shift: &mut Shift<'_>, paced: bool) -> Option<Runnable> {
        shift.take_global(local.borrow_mut().ready_mut(), paced)
    }

    /// Run a kernel service pass without deferring it, then detach and run one
    /// callback batch. Return the searcher's held count first if a searcher is
    /// supplied and the batch is nonempty.
    #[inline]
    fn catch_up(&mut self, searcher: Option<&mut Searcher<'_>>) {
        self.service(false);
        self.callbacks(searcher);
    }

    /// Try to steal from the other run queues, then publish this worker idle
    /// and look once more. Returns whether to run again instead of waiting,
    /// because the search stole or observed work or a claim answered the last
    /// look, even if that work is gone by the next turn. `searcher` must be
    /// this worker's, with its run queue empty and Local unborrowed. A true
    /// result leaves no publication but may hold a search count. A false result
    /// leaves a live publication for the caller to end through
    /// [`Searcher::finish_park`] once its wait or spin returns.
    fn search_before_park(&self, searcher: &mut Searcher<'_>) -> bool {
        if searcher.search(self.local.borrow_mut().ready_mut()) {
            return true;
        }

        #[cfg(test)]
        tests::at_park(tests::ParkPoint::BeforeIdle);

        if searcher.publish_and_look(self.local.borrow_mut().ready_mut()) {
            return true;
        }

        #[cfg(test)]
        tests::at_park(tests::ParkPoint::BeforeWait);

        false
    }

    /// Drive tasks and one separately pinned root through bounded service
    /// turns. Returns the root output, or `None` with the first failure
    /// retained in the worker through root destruction. The caller then closes
    /// registration and cleans up the worker. A pool worker passes its pick
    /// cadence as `shift`.
    fn drive<Fut: Future>(
        &mut self,
        mut root: Pin<&mut Fut>,
        root_waker: &Waker,
        mut shift: Option<&mut Shift<'_>>,
    ) -> Option<Fut::Output> {
        let (mailbox, role) = {
            let local = self.local.borrow();
            (local.mailbox().clone(), local.role())
        };
        let shared = self.shared.clone();
        let spinner_cfg = shared.cfg.idle_spinner.clone();
        let (pool, index) = match role {
            Role::Pool(index) => (Some(&*shared.pool), Some(index)),
            Role::Dedicated => (None, None),
        };
        let owner = shared.tasks.id();

        // A pool worker offers what a steal left in its run queue if this loop
        // ends on a failure or an unwind, before the caller destroys the root
        // and after the searcher below has dropped. A second handle to the
        // worker's local state lets the guard borrow it while this loop holds
        // the worker.
        let local = self.local.clone();
        let stolen = index.map(|_| OfferStolen(Some(&local)));

        // A pool worker's part in searching and waking. Dropped on every
        // return and unwind of this loop, it withdraws a live idle publication
        // and returns a held search count before the caller destroys the root.
        let mut searcher = index.map(|index| shared.pool.searcher(index));

        // Calibrate with the spin's own condition: a spin ends once any
        // notification moves the worker's word.
        let mut spinner = Spinner::new(&spinner_cfg, || self.parker.moved(self.seen_seq));
        let max_spin =
            Duration::from_micros(spinner_cfg.max_budget_us.try_into().unwrap_or(u64::MAX));

        // The first polls precede the first service pass, so sleeps polled in
        // between compare their deadlines with the time of this start, which
        // follows the construction of the root.
        self.local.borrow_mut().sample_clock();

        // A sleep polled with the root's waker on this thread may skip its
        // timers' lock, as with a task's waker (see the timers module). The
        // record ends with this loop, on return or unwind, since only this loop
        // polls the root for the wakes that such a poll relies on.
        let _root = RootWaker::install(root_waker);

        loop {
            if self.panics.failed() {
                return None;
            }

            // Bound task polling so a self-waking task cannot starve the root,
            // mailbox, or io_uring service. A dedicated worker polls only its
            // root.
            if let (Some(pool), Some(index), Some(searcher), Some(shift)) =
                (pool, index, &mut searcher, &mut shift)
            {
                // While the latest pass left work behind (see
                // `Worker::backlog`), a slice of polling ends the batch, so
                // budgeted passes keep pace however long each poll runs.
                let slice_end = self.backlog.then(|| Instant::now() + BACKLOG_SLICE);

                let limit = self.batches.limit(|| self.local.borrow().next_deadline());
                let mut polled = 0;
                while polled < limit {
                    let Some(runnable) = self.next_runnable(shift) else {
                        break;
                    };
                    polled += 1;

                    // User code can wake a backlog and wait for a peer to run it.
                    // Return the count so those wakes can kick a parked peer.
                    searcher.leave_search();

                    // The inner wrapper handles user polling policy. The poll also
                    // contains the destruction of a finished or cancelled future.
                    match runnable.poll(owner) {
                        AfterPoll::Done => {}

                        // Offer the runnable woken during its poll at the tail
                        // of this worker's run queue. A full queue or a thief's
                        // claim can send it to the global queue.
                        AfterPoll::Requeue(runnable) => {
                            pool.enqueue(self.local.borrow_mut().ready_mut(), index, runnable);
                        }

                        // The future is gone, so releasing the set's reference and
                        // the runnable's runs no user code.
                        AfterPoll::Retire(task) => drop(shared.tasks.remove(&task)),
                    }

                    // A pass could only overflow a full run queue, so the
                    // slice ends the batch once the queue has room.
                    if slice_end.is_some_and(|end| Instant::now() >= end)
                        && self.local.borrow().ready().room() > 0
                    {
                        break;
                    }
                }

                // The next pass times a batch that its limit ended, including
                // one whose last poll also used up the backlog slice.
                self.batches.end(polled, limit);
            }

            // The root has no runnable. Its flag also records notifications
            // forwarded from other workers through the mailbox.
            let poll_root = self.local.borrow_mut().take_root_ready();

            if poll_root {
                // The root can wake work and block waiting for it just as a
                // task can, so return a held count before polling it as well.
                if let Some(searcher) = &mut searcher {
                    searcher.leave_search();
                }

                let mut cx = TaskContext::from_waker(root_waker);

                // A local wake during this poll sets root_ready again, and a
                // foreign wake queues a message that sets it when applied.
                // Pending must not clear a wake caused by the root itself. The
                // poll's record tracks the root's spawns, as a task's does.
                if let Poll::Ready(output) = with_root_poll(|| root.as_mut().poll(&mut cx)) {
                    // The root finished, so its destruction waits for nothing,
                    // and cleanup disposes of what is left in the run queue.
                    if let Some(stolen) = stolen {
                        stolen.disarm();
                    }
                    return Some(output);
                }
            }

            // Observe the worker's word before checking any source of work:
            // completions, permits, messages, and the pool. A notification
            // after this load moves the word, so a wait against it refuses to
            // block.
            self.seen_seq = self.parker.observe();

            // Polls can leave cancelled observers behind. Run one batch before
            // deciding whether kernel service can wait until parking. Reentrant
            // work remains visible to the complete readiness checks below.
            self.callbacks(searcher.as_mut());
            if self.panics.failed() {
                return None;
            }

            // An apparently idle turn can combine kernel service with the wait.
            // The result records whether that enter was actually deferred. A
            // notification without mail does not stop the deferral. This turn
            // still finds the work a claim or grant announces, and every path
            // that runs again instead of parking catches up a deferred enter.
            let defer =
                !self.local.borrow().is_ready() && self.inbox.is_empty() && !mailbox.has_mail();
            let kernel_deferred = self.service(defer);

            #[cfg(test)]
            tests::record_kernel_service(defer, kernel_deferred);

            // Apply foreign messages and completion callbacks before considering
            // a wait. Any tasks they make ready will be polled on the next turn.
            // Messages run no user code, so a held search count stays held
            // through them. The callback batch returns it before running.
            self.messages(&mailbox);
            self.callbacks(searcher.as_mut());
            if self.panics.failed() {
                return None;
            }

            #[cfg(test)]
            tests::at_park(tests::ParkPoint::AfterMessages);

            // Callbacks and messages can submit I/O or make tasks runnable, so
            // the pre-service idle decision alone is not enough to permit parking.
            // They can also drop sleeps registered here, whose removal and
            // released wakers wait for a service pass, which runs first.
            let Snapshot {
                ready,
                needs_kernel,
                pending_submissions,
            } = self.local.borrow().snapshot();

            // Whether a turn that goes round again owes a catch-up: an idle
            // turn must stage work introduced by its callbacks, and a wake
            // alone needs one only if GETEVENTS was deferred. Every exit that
            // goes round again tests this one value. Those after the first are
            // reached only with `pending_submissions` false.
            let owed = (kernel_deferred && needs_kernel) || (defer && pending_submissions);

            // Queued submissions need another service turn even when no task
            // has a notification that would cause it to be polled. A turn that
            // began with messages left in its scratch took no batch, and a
            // batch that started meanwhile may have notified before this
            // turn's observation, so only the mail flag shows it. A
            // notification since this turn's observation may have arrived after
            // its source was checked. Going round again without parking ends a
            // search, and the catch-up's callbacks run user code.
            if ready
                || pending_submissions
                || !self.inbox.is_empty()
                || mailbox.has_mail()
                || self.parker.moved(self.seen_seq)
            {
                if let Some(searcher) = &mut searcher {
                    searcher.leave_search();
                }

                if owed {
                    self.catch_up(None);
                }

                continue;
            }

            // Busy turns use only service's time sample. Take a fresh sample
            // at this actual idle boundary after any elapsed callback time.
            // Waiting for an expired deadline would not block, so this ends a
            // search as well, and the catch-up's callbacks run user code.
            let deadline = self.local.borrow_mut().park_deadline();
            let now = Instant::now();
            if deadline.is_some_and(|deadline| deadline <= now) {
                if let Some(searcher) = &mut searcher {
                    searcher.leave_search();
                }

                if owed {
                    self.catch_up(None);
                }

                continue;
            }

            // Steal, then publish idleness before the last look for work. A
            // push racing this look either shows up here or leaves some worker,
            // not necessarily this one, woken or running to take it.
            if let Some(searcher) = &mut searcher
                && self.search_before_park(searcher)
            {
                // Running again ends a search, and the catch-up's callbacks run
                // user code.
                searcher.leave_search();

                #[cfg(test)]
                if !self.local.borrow().ready().is_empty() {
                    tests::at_park(tests::ParkPoint::Took);
                }

                if owed {
                    self.catch_up(None);
                }

                continue;
            }

            #[cfg(test)]
            tests::before_park();

            // Unfinished requests need the io_uring wait to run deferred kernel
            // work. A futex wake alone cannot advance their I/O.
            if needs_kernel {
                let result = self
                    .local
                    .borrow_mut()
                    .park(&self.parker, self.seen_seq, deadline);

                // Withdraw before callbacks so their kicks cannot spend a wake
                // on this already running worker. A claim's count stays held
                // until the worker returns it before user code, when it goes
                // round again, or at its next park.
                if let Some(searcher) = &mut searcher {
                    searcher.finish_park();
                }

                // After a wait in the kernel, a pool with a worker map checks
                // that this worker still runs in its home's domain.
                if matches!(result, Ok(true))
                    && let (Some(pool), Some(index)) = (pool, index)
                {
                    pool.check_home(index);
                }

                if !result.expect("io_uring kernel wait failed") {
                    // A rejected wait may not have entered the kernel. Complete
                    // its deferred service obligation before another polling turn.
                    self.catch_up(searcher.as_mut());
                }
            } else {
                // A future timer by itself uses a timed futex wait. Spinning
                // is skipped when it could consume the remaining deadline.
                let near_deadline = deadline
                    .is_some_and(|deadline| deadline.saturating_duration_since(now) <= max_spin);

                // Spin unless it could outlast the deadline, then park against
                // the same observation. A spin that saw the word move skips the
                // park, which would refuse to block anyway.
                let seen = self.seen_seq;
                let wait = (near_deadline || !spinner.spin(|| self.parker.moved(seen)))
                    .then(|| self.parker.wait(seen, deadline));
                if let Some(duration) = wait.and_then(Wait::woken) {
                    spinner.on_wake(duration);
                }

                // End this publication even when spinning or a notification
                // avoided blocking. The next park needs a fresh publication.
                if let Some(searcher) = &mut searcher {
                    searcher.finish_park();
                }

                // As after a wait in the kernel above, whether a wake, a
                // timeout or an interruption ended it.
                if wait.is_some_and(Wait::blocked)
                    && let (Some(pool), Some(index)) = (pool, index)
                {
                    pool.check_home(index);
                }
            }

            // The wait may have lasted long, and the next polls precede the
            // next service pass, so a first poll in between must not take a
            // sleep created before the wait to be ahead. Marking the service
            // time stale leaves the clock read to such a poll, so a turn that
            // only repolls registered sleeps reads no clock for them. The pick
            // cadence forgets the wait as well, and the wait leaves the next
            // batch untimed and uncapped.
            self.local.borrow_mut().mark_clock_stale();
            if let Some(shift) = &mut shift {
                shift.rest();
            }
            self.batches.rest();
        }
    }
}

/// The size and limit of a pool worker's batches of task polls, paced so that
/// a turn lasts about [`BATCH_TIME`] and capped at the worker's next deadline.
struct Batches {
    /// Task polls in the next batch unless a deadline caps it.
    size: usize,
    /// When the latest service pass sampled the time, unless the worker waited
    /// idle since, which would make the next batch read as long.
    last_pass: Option<Instant>,
    /// The polls of a batch that its limit ended since the latest pass, and
    /// whether that limit was the paced size, for the next pass to time.
    ended: Option<(usize, bool)>,
    /// The polls of the latest timed batch and the nanoseconds from the pass
    /// before it to the pass after it, which give the time per poll that caps
    /// a batch at the worker's next deadline. No polls before the first.
    timed: (u64, u64),
}

impl Batches {
    /// Full batches, until the first is timed.
    const fn new() -> Self {
        Self {
            size: BATCH_SIZE,
            last_pass: None,
            ended: None,
            timed: (0, 0),
        }
    }

    /// Polls the next batch may make: its paced size, capped so that the batch
    /// ends about when the earliest sleep or request deadline after the latest
    /// pass, from `next_deadline`, comes due, at the time per poll of the
    /// latest timed batch. Without a timed batch or after an idle wait, it is
    /// the paced size and `next_deadline` is not called. At least one.
    #[inline]
    fn limit(&self, next_deadline: impl FnOnce() -> Option<Instant>) -> usize {
        let Some(start) = self.last_pass else {
            return self.size;
        };
        let (polls, elapsed) = self.timed;
        if polls == 0 {
            return self.size;
        }

        // The deadline caps the batch when fewer than its paced size of polls,
        // each taking elapsed / polls, fit before it, which needs a division
        // only then. A cap that ends the batch just before the deadline leaves
        // the next batch one poll, after which a pass fires it.
        match next_deadline() {
            Some(deadline) if deadline > start => {
                let fit = deadline.nanos_since(start).saturating_mul(polls);
                if fit < (self.size as u64).saturating_mul(elapsed) {
                    fit.div_ceil(elapsed) as usize
                } else {
                    self.size
                }
            }
            _ => self.size,
        }
    }

    /// Record a batch that made `polled` polls of its `limit`. Only a batch
    /// that its limit ended is timed: one that ended sooner because the run
    /// queue emptied or the backlog slice ran out is not.
    #[inline]
    const fn end(&mut self, polled: usize, limit: usize) {
        if polled == limit {
            self.ended = Some((polled, limit == self.size));
        }
    }

    /// Record a service pass that sampled `now`, and time the batch before it
    /// from the pass before that, if its limit ended it.
    #[inline]
    fn pass(&mut self, now: Instant) {
        if let Some((polled, full)) = self.ended.take()
            && let Some(start) = self.last_pass
        {
            self.pace(polled, full, now.nanos_since(start).max(1));
        }
        self.last_pass = Some(now);
    }

    /// Forget the latest pass after an idle wait, so the next batch is neither
    /// timed nor capped.
    #[inline]
    const fn rest(&mut self) {
        self.last_pass = None;
    }

    /// Take the time per poll from a batch of `polled` polls that took
    /// `elapsed` nanoseconds from pass to pass, and size the next batch so that
    /// a turn lasts about [`BATCH_TIME`]. Any timed batch can shrink the size,
    /// and only one that polled the full paced size, `full`, can grow it.
    #[inline(never)]
    fn pace(&mut self, polled: usize, full: bool, elapsed: u64) {
        let polls = polled as u64;
        self.timed = (polls, elapsed);

        // The size changes if the paced size would take longer than the target
        // at this time per poll, or if a full batch below the maximum may grow.
        // Otherwise it stays, without a division.
        let target = BATCH_TIME.as_nanos() as u64;
        let size = self.size as u64;
        if size.saturating_mul(elapsed) > polls * target || (full && size < BATCH_SIZE as u64) {
            // Shrink at once after any timed batch, so a worker whose batches
            // a deadline caps still follows polls that turn long. Grow at most
            // twofold, after a full batch only, so a few short polls do not
            // send a worker of long polls back to a full batch.
            let next = ((polls * target + elapsed / 2) / elapsed).clamp(1, BATCH_SIZE as u64);
            self.size = if full {
                next.min(2 * polls)
            } else {
                next.min(size)
            } as usize;
        }
    }
}

/// Guard of a pool worker's drive loop that offers the runnables a steal moved
/// into the worker's run queue and that it has not popped yet (see
/// [`Local::offer_stolen`]) when the loop ends on a failure or an unwind.
/// Only the worker can reach a runnable a steal took alone, so a root
/// destructor that waits for it would otherwise wait on this worker. Dropped
/// before the caller destroys the root.
struct OfferStolen<'a>(
    /// The worker's local state, until disarmed.
    Option<&'a RefCell<Local>>,
);

impl OfferStolen<'_> {
    /// Leave what is left of the stolen runnables to cleanup, once the root
    /// has finished.
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for OfferStolen<'_> {
    fn drop(&mut self) {
        // An unwind can start under a borrow of the local state only in a
        // frame it has already left, so the borrow is free here. Should one
        // remain, cleanup discards the run queue instead.
        if let Some(local) = self.0
            && let Ok(mut local) = local.try_borrow_mut()
        {
            local.offer_stolen();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Cleanup still runs during unwinding. Panics leaks any unclaimed
        // payload so its destruction cannot replace the original failure.
        self.cleanup();
    }
}

/// Run a dedicated or blocking task as its worker's root, containing poll and
/// disposal panics.
struct TaskRoot {
    /// Task retained until the root is destroyed.
    task: Option<BoxedTask>,
}

impl Future for TaskRoot {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        // A contained cancellation or disposal panic ends the task so the worker
        // can proceed with I/O cleanup.
        Panics::contain(|| self.task.as_mut().unwrap().as_mut().poll(cx)).unwrap_or(Poll::Ready(()))
    }
}

impl Drop for TaskRoot {
    fn drop(&mut self) {
        Panics::contain(|| drop(self.task.take()));
    }
}

/// The threads of the pool workers after worker zero, which runs on the
/// runner's thread.
///
/// Worker zero must finish its cleanup before these threads are joined or this
/// value is dropped, so the other workers can pass the shutdown barrier.
#[derive(Default)]
pub struct Threads {
    /// Join handles in worker order, starting at worker one, each joined once
    /// its worker has cleaned up.
    handles: Vec<JoinHandle<()>>,
}

impl Threads {
    /// Start pool worker `index` with `parker`, the parker [`Pool::with_map`]
    /// returned for it, and wait until it has created its io_uring ring. Every
    /// failure of a started worker is sent to `failures`, which interrupts the
    /// root while it runs. The runner collects a later one after joining the
    /// pool.
    ///
    /// Worker zero starts every other worker this way, in index order, after
    /// it enters the shutdown barrier. Panics with a startup failure, after
    /// which worker zero's cleanup stops the workers already started.
    fn start(&mut self, shared: &Arc<Shared>, failures: &Panicker, index: usize, parker: Parker) {
        #[cfg(test)]
        let _fault = tests::before_pool_worker(shared, index);
        let (ready, started) = mpsc::channel();
        let shared = shared.clone();
        let failures = failures.clone();
        let handle = thread::Builder::new()
            .name(format!("iouring-pool-{index}"))
            .stack_size(shared.cfg.thread_stack_size())
            .spawn(move || run_pool_worker(shared, index as u32, parker, ready, failures))
            .expect("pool worker thread must spawn");

        // Keep the handle before waiting, so a worker that fails at startup
        // is still joined.
        self.handles.push(handle);

        // One worker at a time: each has entered the barrier and created its
        // io_uring ring before the next starts. A startup failure resumes
        // here, inside worker zero's root builder, so the runner's root is
        // never built.
        match started
            .recv()
            .expect("pool worker must report its startup before exiting")
        {
            Ok(()) => {}
            Err(panic) => resume_unwind(panic),
        }
    }

    /// Join every worker, resuming the first panic returned by a join. A later
    /// payload is leaked rather than dropped, since its destructor may panic.
    fn join(&mut self) {
        let mut first: Option<Panic> = None;
        for thread in self.handles.drain(..) {
            if let Err(panic) = thread.join() {
                if first.is_none() {
                    first = Some(panic);
                } else {
                    mem::forget(panic);
                }
            }
        }
        if let Some(panic) = first {
            resume_unwind(panic);
        }
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        // Joins the workers when an unwind skips the runner's own join. Worker
        // zero's cleanup, which runs first, has stopped them.
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| self.join())) {
            mem::forget(panic);
        }
    }
}

/// Reports that the kernel refused pool worker `index`'s home, with the mask
/// the worker runs on instead, and stops the pool's use of its worker map,
/// which no longer matches. Panics under [`Placement::Manual`], whose homes
/// are explicit.
fn refused(shared: &Shared, index: u32) {
    shared.pool.refuse_home(index);
    let mask = CpuSet::current();
    assert!(
        !matches!(shared.cfg.placement, Placement::Manual { .. }),
        "the kernel refused manual home of pool worker {index}, which runs on {mask:?}"
    );
    warn!(worker = index, ?mask, "pool worker home refused");
}

/// Run pool worker `index` on its own thread until worker zero stops the
/// pool. Reports readiness, or the startup failure, through `ready`.
///
/// Once started, the worker sends every failure to `failures` and wakes worker
/// zero's root, which takes the failure before its next poll. A failure that
/// ends the worker early goes before cleanup, since cleanup waits for the pool
/// to close, which happens only once worker zero's root ends.
fn run_pool_worker(
    shared: Arc<Shared>,
    index: u32,
    parker: Parker,
    ready: mpsc::Sender<Result<(), Panic>>,
    failures: Panicker,
) {
    // Kept beyond the worker, so a failure reported after its cleanup can
    // still wake worker zero's root.
    let pool = shared.pool.clone();

    // Readiness is sent only once the worker exists with its io_uring ring and
    // TLS. The sender is kept until then so a startup failure can be returned.
    let mut ready = Some(ready);
    let result = catch_unwind(AssertUnwindSafe(|| {
        // Home the worker before it creates its ring and calibrates its
        // spinner. A refused home fails a manual runner, and otherwise
        // leaves the worker on the runner's starting mask and the pool
        // without its worker map.
        if let Some(placement) = &shared.placement
            && placement.enter(index as usize) == Entry::Refused
        {
            refused(&shared, index);
        }

        let (mut worker, _) = Worker::run(
            shared,
            Role::Pool(index),
            parker,
            || {
                let _ = ready.take().unwrap().send(Ok(()));

                // The root only waits for worker zero to stop the pool, which
                // wakes it through this worker's mailbox.
                poll_fn(|_| {
                    if pool.is_stopped() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
            },
            None,
        )?;

        // A failure that ended the drive loop is reported before cleanup.
        if let Some(panic) = worker.take_panic() {
            failures.notify(panic);
            let _ = pool.mailbox(0).send(Message::WakeRoot);
        }
        worker.cleanup();
        Ok::<_, Panic>(worker.take_panic())
    }));
    let panic = match result {
        Ok(Ok(None)) => return,
        Ok(Ok(Some(panic))) | Ok(Err(panic)) | Err(panic) => panic,
    };

    match ready {
        // A worker that never started must keep the root from running. The
        // send fails only if the starter is gone, and then the payload is
        // leaked rather than dropped, since its destructor may panic.
        Some(ready) => {
            if let Err(error) = ready.send(Err(panic)) {
                mem::forget(error);
            }
        }

        // A failure during cleanup, or one that escaped the worker, reaches
        // the runner the same way as one that ended the drive loop.
        None => {
            failures.notify(panic);
            let _ = pool.mailbox(0).send(Message::WakeRoot);
        }
    }
}

/// Native io_uring runner executing ordinary tasks on a pool of workers, the
/// first on its calling thread.
///
/// The root future doesn't have to be Send and always runs on the calling
/// thread. Ordinary spawned futures run on whichever pool worker takes them,
/// and dedicated and blocking ones on threads of their own. The runner waits
/// for every pool worker, dedicated worker cleanup, and retained writes,
/// syncs, and resizes before returning or resuming a panic. Native thread-local
/// destruction may follow.
pub struct Runner {
    /// Settings validated before any runtime resources are created.
    cfg: Config,
}

impl Runner {
    /// Construct a runner without acquiring storage or creating an io_uring ring.
    pub const fn new(cfg: Config) -> Self {
        Self { cfg }
    }
}

impl Default for Runner {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl crate::Runner for Runner {
    type Context = Context;

    fn start<F, Fut>(mut self, f: F) -> Fut::Output
    where
        F: FnOnce(Context) -> Fut,
        Fut: Future,
    {
        // Reject nesting and invalid settings before acquiring storage or threads.
        Scope::assert_vacant();
        self.cfg.validate();

        // A planned runner plans its cores before acquiring storage or creating
        // any worker, with the worker count unless configured, and charges them
        // in the process-wide occupancy table. The charge is held until the
        // workers have joined, also on unwind, so it is declared before them.
        let (start, placement, map, rayon, _charge) = match &self.cfg.placement {
            Placement::Inherit => (None, None, None, None, None),
            placement => {
                let workers = self
                    .cfg
                    .worker_threads_set
                    .then_some(self.cfg.worker_threads);
                let planned = Planned::resolve(placement, workers);
                debug!(
                    plan = %planned.plan,
                    occupancy = ?Charge::occupied(),
                    "planned io_uring placement"
                );
                self.cfg.worker_threads = planned.plan.workers;
                (
                    planned.start,
                    planned.homes,
                    planned.map,
                    Some(planned.rayon),
                    Some(planned.charge),
                )
            }
        };

        // On Linux 6.16 and later without upstream fix 3eff68bce255, a private
        // futex wait that io_uring queues before the process has created its
        // first thread lands in the global futex hash. The first thread
        // created afterwards installs the process's private hash, where every
        // later wake looks instead, so that ring wait never completes. Worker
        // zero runs on this thread, and with one worker the process can have
        // no other thread. Creating a thread before any worker can queue a
        // ring wait installs the private hash first, and the hash outlives the
        // thread. This runs on every start, since one thread costs little and
        // needs no reasoning about which threads exist already. Upstream commit
        // 3eff68bce255 ("io_uring/futex: allocate private hash before
        // waiting", merged for 7.4 and backported to 6.18.60, 7.2.14 and
        // 7.3.2) fixes the kernel. Remove this once the documented kernel
        // target excludes every release without that fix.
        let hash = thread::Builder::new().spawn(|| {}).unwrap_or_else(|error| {
            panic!("failed to create the io_uring futex hash thread: {error}")
        });
        hash.join().expect("an empty thread cannot panic");

        let mut registry = Registry::new();
        let mut runtime_registry = registry.sub_registry(METRICS_PREFIX);
        let metrics = TaskMetrics::new(&mut runtime_registry);
        let pending_operations = runtime_registry.register(
            "pending_operations",
            "Number of active logical requests across io_uring workers",
            raw::Gauge::default(),
        );
        let process = ProcessMetrics::init(&mut runtime_registry);

        let storage = Storage::new(StorageConfig {
            storage_directory: self.cfg.storage_directory.clone(),
            blob_layouts: self.cfg.storage_blob_layouts.clone(),
        });

        // Storage construction acquires the directory hold first. This sync
        // therefore includes any straggling writes from a preceding runner.
        crate::storage::sync(&self.cfg.storage_directory).unwrap_or_else(|error| {
            panic!(
                "failed to sync storage filesystem at startup ({}): {error}",
                self.cfg.storage_directory.display()
            );
        });

        let storage = MeteredStorage::new(storage, &mut runtime_registry);
        let network = MeteredNetwork::new(
            Network::new(NetworkConfig {
                tcp_nodelay: self.cfg.tcp_nodelay,
                zero_linger: self.cfg.zero_linger,
                connect_timeout: self.cfg.connect_timeout,
                read_write_timeout: self.cfg.read_write_timeout,
                read_buffer_size: self.cfg.read_buffer_size,
            }),
            &mut runtime_registry,
        );
        let (panicker, tasks) = Panicker::new(self.cfg.catch_panics);

        // Pool::with_map creates every pool worker's parker, its mailbox, and
        // the unparker the idle state wakes it through before any worker
        // starts, so a push can wake any of them from the first spawn on. Each
        // worker starts with the parker the pool created for it. The pool takes
        // the map of which workers share a domain, if the homes span domains.
        let (pool, parkers) = Pool::with_map(self.cfg.worker_threads, map);
        let workers = pool.workers();
        let mut parkers = parkers.into_iter();
        let parker = parkers.next().expect("the pool must have worker zero");

        let shared = Arc::new(Shared {
            cfg: self.cfg,
            pool: Arc::new(pool),
            registry,
            metrics,
            pending_operations,
            shutdown: Mutex::new(Stopper::default()),
            panicker,
            workers: Arc::new(Workers::default()),
            tasks: Tasks::new(workers),
            storage,
            network,
            start,
            placement,
            rayon,
        });

        // Worker zero runs on this thread, homed with the first planned
        // workers. The starting mask returns when the runner returns or
        // unwinds, once the pool is joined and dedicated workers have finished.
        let (homed, _home) = shared
            .placement
            .as_ref()
            .map_or((true, None), Homes::enter_runner);

        // A refused home fails a manual runner. Otherwise it leaves the worker
        // map wrong, so the pool stops using it. Every pool worker homes itself
        // before it reports ready, so the map is settled before the root runs.
        if !homed {
            refused(&shared, 0);
        }

        let label = Label::root();
        shared.metrics.tasks_spawned.get_or_create(&label).inc();

        let metric = MetricHandle::new(shared.metrics.tasks_running.get_or_create(&label).clone());
        let tree = Tree::root();
        let context_shared = shared.clone();
        let context_tree = tree.clone();

        // A pool worker that fails interrupts the root even when task panics
        // are caught, since the pool cannot run without it. The worker wakes
        // the root, which takes the failure before each poll. The receiver
        // outlives the root, so a failure after the root completes still fails
        // the runner.
        let mut threads = Threads::default();
        let (pool_panicker, mut pool_failures) = Panicker::new(false);

        // The root factory needs TLS installed so it can synchronously spawn or
        // register work, and it runs only once every pool worker has started.
        // Task panics interrupt the root inside the pool failure check, so they
        // are observed only until the root completes, before its state is
        // destroyed.
        let output = Worker::run(
            shared.clone(),
            Role::Pool(0),
            parker,
            || {
                // The other pool workers start from the starting mask, not
                // worker zero's home, so one whose home is refused keeps it.
                let spawn = || {
                    for (index, parker) in (1..).zip(parkers) {
                        threads.start(&shared, &pool_panicker, index, parker);
                    }
                };
                match (shared.start, &shared.placement) {
                    (Some(start), Some(placement)) => {
                        widened(start, |_| spawn());

                        // Widening moved worker zero off its home and back. A
                        // refused return is handled as a refused home, before
                        // the root runs.
                        if homed && placement.verify(0) == Entry::Refused {
                            refused(&shared, 0);
                        }
                    }
                    _ => spawn(),
                }
                let root = tasks.interrupt(f(Context {
                    name: label.name().to_string(),
                    attributes: Vec::new(),
                    shared: context_shared,
                    tree: context_tree,
                    execution: Execution::default(),
                }));
                let failures = &mut pool_failures;
                async move {
                    let mut root = pin!(root);
                    poll_fn(|cx| {
                        if let Some(panic) = failures.try_take() {
                            resume_unwind(panic);
                        }
                        root.as_mut().poll(cx)
                    })
                    .await
                }
            },
            Some(Box::pin(process.collect(Sleep::new))),
        )
        .and_then(|(mut worker, output)| {
            #[cfg(test)]
            tests::before_abort();

            // The root is gone and the pool is closed. Abort ordinary,
            // dedicated, and blocking tasks, then clean up this worker, which
            // stops the other pool workers and waits for them to drain the
            // task set.
            worker.panics.run(|| tree.abort());
            worker.cleanup();
            worker.panics.run(|| threads.join());
            if let Some(panic) = pool_failures.try_take() {
                worker.panics.retain(panic);
            }

            // Dedicated worker cleanup may depend on resources released by pool
            // task disposal or I/O retirement, so drain the pool first.
            shared.workers.wait();
            worker.result(output)
        });
        metric.finish();

        match output {
            Ok(output) => output,
            Err(panic) => resume_unwind(panic),
        }
    }
}

#[cfg(test)]
pub mod tests;
