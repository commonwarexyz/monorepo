//! Worker execution and runner-wide lifecycle.
//!
//! A [pool] of workers polls ordinary tasks, worker zero on the calling thread
//! and the others on threads of their own. Each dedicated task gets a separate
//! thread and io_uring ring. Blocking tasks run one at a time on blocking
//! threads, each of which keeps its worker between tasks. A blocking thread's
//! worker has no ring, and the blocking I/O worker performs its I/O. All
//! workers share configuration and services through [`Shared`], while
//! execution state stays in each worker's [`Local`].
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
//!   |     `-- Workers <------------ ActiveWorker, BlockingThread, BlockingIo
//!   |           +-- idle blocking threads, queued blocking tasks
//!   |           `-- the blocking I/O worker's mailbox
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
//!   |     +-- Uplink and tickets (blocking threads only: the way to the
//!   |     |     blocking I/O worker, the root's handed-over requests)
//!   |     +-- Driver (all but blocking threads)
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
//!   +-- panics (first failure retained through cleanup)
//!   `-- spinner (idle spin policy, calibrated by the first drive)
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
//! dedicated worker, the dedicated task it was started for, or the current
//! blocking task, runs as its root. Pool workers after worker zero run a root
//! that ends when worker zero stops the pool, and the blocking I/O worker one
//! that ends when [`Workers`] stops it.
//!
//! ## Task placement
//!
//! Factories run on the spawning caller. Registration allocates an ordinary
//! task and retains it in [`Tasks`] on the caller's thread, then delivers its
//! first runnable. A pool worker keeps it when nothing else is queued there or
//! when it is the pool's only worker. Every other spawn, including one from a
//! busy pool worker, goes to the pool's global queue, which wakes a parked
//! worker.
//!
//! A wake queues the task in the run queue of the pool worker that wakes it. A
//! wake from outside the pool or on a closing worker pushes it into the global
//! queue, which any pool worker takes from. A wake during a poll requeues the
//! task on its poller. A queued task can still move, to the global queue when
//! its run queue overflows or to a worker that steals it, as the
//! [pool](super::sched::pool) describes.
//!
//! A push that leaves a stealable backlog offers it to a parked worker unless
//! an existing search count covers finding or handing on that work. A count
//! can belong to a searching worker or to a wake that has reserved it but has
//! not yet claimed a worker.
//!
//! ```text
//! ordinary spawn:
//!   check Tasks --> factory --> Task::register
//!                                  +-- pool worker, quiet or alone --> its run queue
//!                                  `-- otherwise --> global queue --> any pool worker
//!                                                                     +-- first: poll
//!                                                                     `-- rest: run queue
//!
//! dedicated spawn:
//!   Workers::reserve --> factory --> new thread
//!                                      |
//!                                      v
//!                               Worker::run_task
//!                                      |
//!                                      v
//!                               drop ActiveWorker
//!
//! blocking spawn:
//!   Workers::reserve --> factory --> Workers::submit
//!                                      +-- idle blocking thread --> wake it
//!                                      +-- below the limit --> new blocking thread
//!                                      `-- otherwise --> wait in the queue
//!                                                          |
//!                                                          v
//!                       Worker::run_blocking (reopen, run, close, keep worker)
//!                                                          |
//!                                                          v
//!                         drop ActiveWorker --> next queued task, or wait idle
//! ```
//!
//! [`ActiveWorker`] keeps the launch counted from before factory construction
//! until worker cleanup and failure reporting finish. It retains only the
//! [`Workers`] barrier, allowing the launch's [`Shared`] owners to be released
//! first. A blocking thread's worker keeps its own reference to [`Shared`]
//! until the thread exits, and [`BlockingThread`] keeps the thread counted
//! until then.
//!
//! A blocking thread runs one blocking task at a time as its worker's root.
//! When the root ends, the worker closes every registration of the task, as a
//! dedicated worker's cleanup does, but keeps itself. Before the next task it
//! reopens with a new mailbox and new timers, so the I/O handles, sleeps and
//! wakers that the previous task left behind find their worker closed. A
//! thread that finds no queued task waits idle on its parker, listed in
//! [`Workers`]. A spawn wakes the most recently idle thread, so surplus
//! threads reach their keep-alive and exit. A worker that failed is not
//! reused: its thread destroys it and runs the next queued task on a new
//! worker, or exits if none is queued.
//!
//! I/O and sleeps register directly with the worker that first polls them,
//! except that a blocking thread's worker hands its I/O to the blocking I/O
//! worker (see below). When I/O is polled later on another worker, the
//! registering worker forwards its result through a channel. Later polls of a
//! sleep use its registering worker's timers even on another thread. A drop on
//! that worker queues removal while the worker is open. Otherwise the drop
//! removes the registration directly (see [`super::sched::timers`]).
//! Mailboxes carry root wakes, the observation transfers and cancellations of
//! I/O, and the admissions and releases of blocking threads' I/O.
//!
//! Each turn polls a bounded batch of tasks and checks the root's wake flag,
//! services I/O and timers, and applies a bounded batch of mailbox messages.
//! Deferred callbacks run between these phases. A turn observes its worker's
//! word after the polls and before it checks any source of work. While the
//! latest service pass left due sleeps, request deadlines, cancellations, or
//! kernel task work behind, a pool worker ends its batch once it has polled for
//! [`BACKLOG_SLICE`] and its run queue has room. A pool worker's service also
//! expires the due timers of a peer stalled in a long poll (see
//! [`super::sched::timers`]).
//!
//! A pool worker looks at the global queue first every
//! [`Config::with_global_queue_interval`] picks. On other picks it tries the
//! global queue if its run queue is empty and the global mirror is nonzero.
//! Taking a share returns one runnable to poll next and queues the rest in the
//! run queue, no more than it has room for and no more than would fill it to
//! half. A pool worker that finds both queues empty after a service pass tries
//! to steal before parking, or relies on workers already holding search counts
//! when the search cap refuses it.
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
//! ## Blocking I/O
//!
//! A blocking thread's worker has no ring, since the kernel resources of a ring
//! (a file descriptor, ring memory, a pool of io-wq workers, and a storage
//! queue depth) must not grow with blocking concurrency. It hands each I/O
//! request, with the channel its result goes to, to the blocking I/O worker as
//! a [`Message::Admit`], and the operation observes that channel from the
//! start.
//! The first request starts the worker on its own thread, synchronously and
//! outside any lock or borrow of the requesting worker. The worker has a ring
//! and runs no task, and [`Workers`] lists its mailbox once its ring exists.
//!
//! ```text
//! blocking task                      blocking I/O worker
//!   Operation::register
//!     +-- Admit(request, sender, ticket) ---> admit, record the waiter ID
//!     |                                          in the ticket
//!     `-- track the ticket                       |
//!   poll: closed ticket, or the channel           v
//!   drop: Release(ticket) ------------------> stop observing the waiter
//!   root ends: close each live ticket,
//!     Release(ticket) -----------------------> stop observing the waiter
//! ```
//!
//! Each admission carries a [`Ticket`] that the worker fills with the
//! request's waiter ID. A release follows its admission in the same mailbox,
//! so the worker finds the ID when it applies the release, which cancels a
//! read or network request and lets a write, sync, or resize finish. When a
//! blocking task ends, its worker closes the tickets that an operation still
//! holds and releases them, so an operation that escaped the task reports
//! closure when polled, even with its result already sent, as it would on a
//! dedicated task's closed worker. An observer waiting for that operation is
//! woken once the blocking I/O worker applies the release. A detached sync
//! carries no ticket, since its handle outlives the task.
//!
//! [`Ticket`]: super::engine::mailbox::Ticket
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
//!                                  wait for dedicated and blocking tasks to
//!                                  finish, blocking threads to destroy their
//!                                  workers, and the blocking I/O worker to
//!                                  drain and destroy itself
//!                                                    |
//!                                                    v
//!                                  collect a blocking I/O worker failure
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
//! Closing the worker registry also wakes the idle blocking threads, which
//! exit. A blocking thread still running a task, or started for a task accepted
//! before the registry closed, takes queued tasks until none remain, then
//! exits. Each blocking thread destroys its worker, with its reference to
//! [`Shared`], before the runner stops waiting for it. Its native
//! thread-local destructors may still run after the runner returns.
//!
//! The blocking I/O worker keeps running while blocking tasks run, the pool's
//! shutdown included. Once the registry has closed and no dedicated or
//! blocking task and no blocking thread remains, [`Workers`] tells it to stop
//! and wakes its root, since nothing can hand it another request. Its cleanup
//! closes its mailbox and admits the queued writes, syncs, and resizes in send
//! order, since their tasks registered them, and finishes them with the
//! requests it already holds. It destroys itself, with its reference to
//! [`Shared`], before [`Workers`] unlists it and the runner stops waiting.
//!
//! Work spawned by root destruction participates in shutdown. Each worker keeps
//! TLS installed while destroying tasks, draining retained writes, syncs, and
//! resizes, retiring cancellations, and running deferred callbacks. Native
//! thread-local destruction on dedicated and blocking threads can follow
//! registration release.
//!
//! ## Failures
//!
//! A pool worker that fails sends the failure to the runner's worker failure
//! channel ([`Shared::failures`]), then wakes worker zero's root, which takes
//! the failure before its next poll and unwinds with it, whether or not task
//! panics are caught. A worker that fails while the pool runs reports before
//! its cleanup, since cleanup waits for the pool to close, which needs the root
//! to end. The channel outlives the root, so a failure after the root
//! completes is taken once the pool is joined. Only the first failure is
//! delivered.
//!
//! The blocking I/O worker reports its failures the same way, since blocking
//! tasks cannot perform I/O without it, and none replaces it. One after the
//! root completes is taken once [`Workers`] has stopped waiting for it. A
//! failure to start it is reported like a task panic instead, and the request
//! that started it reports closure, so a later request can try again.

use super::{
    engine::{
        deferred::Deferred,
        mailbox::{Mailbox, Message},
        park::{Parker, Unparker},
    },
    panics::{Panic, Panics},
    sched::{
        idle::{MAX_WORKERS, Searcher},
        local::{Local, Role, RootWaker, Scope, Service, Snapshot, Uplink},
        pool::{Pick, Pool, Shift},
        task::{AfterPoll, Runnable, Task},
        tasks::Tasks,
        timers::Sleep,
    },
    spinner::{Config as SpinnerConfig, Spinner},
    wheel::MAX_TIMEOUT,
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
    sync::{Condvar, Mutex, MutexGuard},
    sys_rng,
};
use governor::clock::{Clock as GClock, ReasonablyRealtime};
use rand_core::{Rng, TryCryptoRng, TryRng};
use std::{
    cell::RefCell,
    collections::VecDeque,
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

/// Maximum task polls or mailbox messages processed before yielding to other work.
const BATCH_SIZE: usize = 64;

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
/// Between two passes the worker polls a batch of up to [`BATCH_SIZE`] tasks,
/// so with long polls a full batch would hold each further budget back by that
/// many polls. While the latest pass left work behind (see
/// [`Worker::backlog`]), the worker also checks the time after each poll and
/// ends the batch once this slice has passed and its run queue has room, so the
/// next pass follows after about one slice and one poll, plus the root poll and
/// callbacks of the turn. A pass into a full run queue could fire only one
/// sleep, whose wake would overflow the queue. A budget's pass is short next to
/// the slice, so tasks keep most of the worker while a backlog drains. A batch
/// still ends earlier at [`BATCH_SIZE`] polls or an empty queue.
///
/// [`BUDGET`]: super::wheel::BUDGET
const BACKLOG_SLICE: Duration = Duration::from_micros(50);

/// Pinned future polled as a dedicated worker's root, or the runner's service
/// task before it becomes a [`Task`].
type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Configuration for the native io_uring runtime.
///
/// A pool of [`Self::with_worker_threads`] workers polls ordinary tasks, the
/// first on the thread calling [`crate::Runner::start`]. Each dedicated task
/// receives a fresh thread and io_uring ring. Blocking tasks run on up to
/// [`Self::with_max_blocking_threads`] threads without rings, whose I/O one
/// blocking I/O worker performs on its own ring. Shutdown completes retained
/// writes, syncs, and resizes without a configured time limit.
#[derive(Clone)]
pub struct Config {
    /// Pool workers, including the calling thread.
    worker_threads: usize,
    /// Threads that run blocking tasks at once, defaulting to 512.
    max_blocking_threads: usize,
    /// How long a blocking thread waits idle for another task before it
    /// exits, 10 seconds.
    blocking_keep_alive: Duration,
    /// Every Nth poll of a busy pool worker looks at the global queue first,
    /// defaulting to 31.
    global_queue_interval: u32,
    /// SQ entries of each worker's ring, defaulting to 1024, or 128 in tests.
    ring_size: u32,
    /// Storage operations each worker keeps in flight, defaulting to 1024.
    storage_queue_depth: u32,
    /// Idle spinning policy, shared by all workers.
    idle_spinner: SpinnerConfig,
    /// Stack size for pool, dedicated worker, blocking, blocking I/O, and
    /// Rayon threads.
    thread_stack_size: usize,
    /// Whether spawned-task panics and dedicated and blocking worker failures
    /// are caught. Task-disposal panics during worker execution are contained
    /// with either setting.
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
}

impl Config {
    /// Return the default runtime configuration with a generated temporary directory.
    pub fn new() -> Self {
        let suffix = sys_rng().next_u64();

        Self {
            worker_threads: 2,
            max_blocking_threads: 512,
            blocking_keep_alive: Duration::from_secs(10),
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
        }
    }

    /// Set the number of pool workers, including the calling thread. Defaults
    /// to 2.
    ///
    /// Must be between 1 and 64. Each worker has its own io_uring ring.
    /// Dedicated and blocking threads and the blocking I/O worker are
    /// additional to this count.
    pub const fn with_worker_threads(mut self, workers: usize) -> Self {
        self.worker_threads = workers;
        self
    }

    /// Set the maximum number of threads that run blocking tasks at once.
    /// Defaults to 512.
    ///
    /// Must be nonzero. A blocking task runs on an idle blocking thread, or on
    /// a new one while fewer than this many exist. Otherwise it waits, in
    /// spawn order, for a blocking thread to finish its task. A blocking thread
    /// exits once it has waited 10 seconds without a task. Blocking threads
    /// have no io_uring ring: one blocking I/O worker, outside this limit and
    /// started by the first blocking task's I/O, performs the I/O of all of
    /// them on its own ring until shutdown. A blocking task that waits for
    /// another blocking task, including the one that [`crate::Resolver::resolve`]
    /// spawns, keeps its thread while it waits, so this many such waits at once
    /// deadlock. Dedicated tasks run on threads of their own outside this
    /// limit.
    pub const fn with_max_blocking_threads(mut self, threads: usize) -> Self {
        self.max_blocking_threads = threads;
        self
    }

    /// Set how often a busy pool worker looks at the global queue first: every
    /// `interval`th poll. Defaults to 31.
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
    /// so busy workers together can keep more operations in flight. Blocking
    /// tasks share the limit of the blocking I/O worker.
    pub const fn with_storage_queue_depth(mut self, depth: u32) -> Self {
        self.storage_queue_depth = depth;
        self
    }

    /// Set idle spinning policy. Use [`SpinnerConfig::disabled`] to disable it.
    pub const fn with_idle_spinner(mut self, config: SpinnerConfig) -> Self {
        self.idle_spinner = config;
        self
    }

    /// Set the stack size of pool, dedicated worker, blocking, blocking I/O,
    /// and Rayon threads. Worker zero runs on the calling thread and keeps its
    /// stack.
    pub const fn with_thread_stack_size(mut self, size: usize) -> Self {
        self.thread_stack_size = size;
        self
    }

    /// Set whether spawned-task panics and dedicated and blocking worker
    /// failures are caught.
    ///
    /// Caught failures are logged without interrupting the root. Propagated
    /// failures are observed only while the root is executing. A failure of a
    /// pool worker or of the blocking I/O worker itself, such as an io_uring
    /// error, fails the runner with either setting. That includes a panic in a
    /// waker or buffer destructor that a blocking task's I/O runs on the
    /// blocking I/O worker. It interrupts the root while the root runs, and
    /// otherwise the runner resumes it after shutdown.
    ///
    /// A worker that fails to start, for example because its io_uring ring
    /// cannot be created, reports the error through the panic hook. With
    /// `panic = "abort"`, such a failure aborts the process with either
    /// setting, like a failure to spawn the worker's thread. Otherwise, a
    /// blocking I/O worker that fails to start is reported like a task panic,
    /// and the blocking task's I/O that started it fails as on a closed
    /// worker.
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

    /// Return the number of pool workers, including the calling thread.
    pub const fn worker_threads(&self) -> usize {
        self.worker_threads
    }

    /// Return the maximum number of threads that run blocking tasks at once.
    pub const fn max_blocking_threads(&self) -> usize {
        self.max_blocking_threads
    }

    /// Return how often a busy pool worker looks at the global queue first:
    /// every Nth poll.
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

    /// Return per-worker idle spinning configuration.
    pub const fn idle_spinner(&self) -> &SpinnerConfig {
        &self.idle_spinner
    }

    /// Return the configured pool, dedicated worker, blocking, blocking I/O,
    /// and Rayon thread stack size.
    pub const fn thread_stack_size(&self) -> usize {
        self.thread_stack_size
    }

    /// Return whether spawned-task panics and dedicated and blocking worker
    /// failures are caught.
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
        assert!(
            self.max_blocking_threads != 0,
            "max blocking threads must be nonzero"
        );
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

/// Registration and cleanup barrier for dedicated and blocking tasks, the
/// threads that run blocking tasks, and the blocking I/O worker.
///
/// A blocking task waits in the queue until a blocking thread takes it. Its
/// spawn wakes the most recently idle blocking thread, or starts a new thread
/// while fewer than the configured maximum hold seats. Every blocking thread
/// checks the queue under the lock before it waits idle or gives up its seat,
/// so each queued task has a thread that will take it.
///
/// The first I/O request of a blocking task starts the blocking I/O worker,
/// which performs every blocking task's I/O on its ring. It stops once the
/// registry has closed and no dedicated or blocking task and no blocking
/// thread remains, since only a blocking task's worker hands it requests, and
/// none can start afterwards.
#[derive(Default)]
struct Workers {
    /// Registration gate, counts, idle blocking threads, queued blocking
    /// tasks, and the blocking I/O worker, protected by the same lock.
    state: Mutex<WorkerState>,
    /// Notify shutdown when the last accepted task, blocking thread, and
    /// blocking I/O worker finish cleanup.
    done: Condvar,
    /// Held while the blocking I/O worker starts, so one caller starts it and
    /// the others wait for its ring, without holding the registry's lock.
    io_start: Mutex<()>,
}

/// Tasks and threads that shutdown must still wait for, with the blocking
/// threads waiting idle and the blocking tasks waiting for a thread.
#[derive(Default)]
struct WorkerState {
    /// Whether shutdown has stopped accepting new tasks.
    closed: bool,
    /// Accepted dedicated and blocking tasks whose factories, execution, or
    /// cleanup have not finished.
    active: usize,
    /// Blocking threads that run a task, wait idle for one, or are starting,
    /// at most the configured maximum.
    seats: usize,
    /// Blocking threads that have not finished their final cleanup, including
    /// those that have given up their seat.
    threads: usize,
    /// Unparkers of the blocking threads waiting idle, the most recently idle
    /// last.
    parked: Vec<Unparker>,
    /// Blocking tasks that no thread has taken yet, oldest first.
    queue: VecDeque<Launch>,
    /// Mailbox of the blocking I/O worker, listed once its ring exists and
    /// until the worker has been destroyed.
    io: Option<Arc<Mailbox>>,
    /// Whether the blocking I/O worker has been told to stop, or has been
    /// destroyed, after which none starts again.
    io_stop: bool,
}

impl WorkerState {
    /// Whether shutdown has nothing left to wait for.
    const fn is_done(&self) -> bool {
        self.active == 0 && self.threads == 0 && self.io.is_none()
    }

    /// Decide whether the blocking I/O worker must stop, returning its mailbox
    /// to wake its root through. By then registration has closed and no task
    /// or blocking thread remains, so none can hand it another request.
    fn stop_io(&mut self) -> Option<Arc<Mailbox>> {
        if !self.closed || self.active != 0 || self.threads != 0 || self.io_stop {
            return None;
        }
        let io = self.io.clone()?;
        self.io_stop = true;
        Some(io)
    }

    /// Remove the blocking thread waiting on `parker` from the idle list, if
    /// it is listed.
    fn withdraw(&mut self, parker: &Parker) {
        if let Some(index) = self
            .parked
            .iter()
            .position(|unparker| unparker.unparks(parker))
        {
            self.parked.remove(index);
        }
    }
}

impl Workers {
    /// Reserve a dedicated or blocking task before its factory runs, unless
    /// registration has closed.
    fn reserve(self: &Arc<Self>) -> Option<ActiveWorker> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }

        // Closing registration under this same lock cannot miss an accepted launch.
        state.active += 1;
        Some(ActiveWorker(self.clone()))
    }

    /// Stop accepting workers while retaining every existing registration,
    /// wake the idle blocking threads so they exit, and stop the blocking I/O
    /// worker if no task or blocking thread remains.
    fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        let parked = mem::take(&mut state.parked);
        self.settle(state);
        for unparker in parked {
            unparker.unpark();
        }
    }

    /// Release `state` after a change that can end shutdown's wait or leave
    /// nothing that can hand the blocking I/O worker a request. Notifies
    /// shutdown in the first case, and stops the worker and wakes its root in
    /// the second.
    fn settle(&self, mut state: MutexGuard<'_, WorkerState>) {
        let io = state.stop_io();
        if state.is_done() {
            self.done.notify_all();
        }
        drop(state);
        if let Some(io) = io {
            let _ = io.send(Message::WakeRoot);
        }
    }

    /// Wait until every accepted dedicated or blocking task has finished its
    /// cleanup, every blocking thread has destroyed its worker, and the
    /// blocking I/O worker has destroyed itself. Call after [`Self::close`] so
    /// no new reservation can extend the count.
    fn wait(&self) {
        let mut state = self.state.lock();
        while !state.is_done() {
            self.done.wait(&mut state);
        }
    }

    /// Queue a reserved blocking task and wake the most recently idle blocking
    /// thread. Without one, start a thread while fewer than the configured
    /// maximum hold seats. The task goes to whichever blocking thread takes
    /// the oldest queued task next, which may be one that finishes its task
    /// first.
    ///
    /// A new thread is created under the lock and before the task is queued,
    /// so it can take the task only once the lock is released, and a failure
    /// leaves the task with the caller. Panics in the caller if thread
    /// creation fails, after destroying the task outside the lock.
    fn submit(self: &Arc<Self>, launch: Launch, cfg: &Config) {
        let mut state = self.state.lock();
        if let Some(unparker) = state.parked.pop() {
            state.queue.push_back(launch);
            drop(state);
            unparker.unpark();
            return;
        }

        if state.seats < cfg.max_blocking_threads {
            cfg_if::cfg_if! {
                if #[cfg(test)] {
                    let fault = tests::before_blocking_thread(self);
                } else {
                    let fault: std::io::Result<()> = Ok(());
                }
            }
            let workers = self.clone();
            let started = fault.and_then(|()| {
                thread::Builder::new()
                    .name("iouring-blk".into())
                    .stack_size(cfg.thread_stack_size)
                    .spawn(move || run_blocking_thread(workers))
            });
            if let Err(error) = started {
                drop(state);
                drop(launch);
                panic!("failed to spawn thread: {error}");
            }
            state.seats += 1;
            state.threads += 1;
        }
        state.queue.push_back(launch);
    }

    /// Take the oldest queued blocking task for a blocking thread. With no
    /// task queued, a thread that has a worker lists itself idle and waits on
    /// `idle`'s parker until a spawn or closure notifies it, for at most
    /// `idle`'s keep-alive in all.
    ///
    /// Returns `None`, after giving up the thread's seat, once the registry
    /// has closed, the keep-alive has passed, or the thread has no worker. The
    /// thread must then exit.
    fn next(&self, idle: Option<(&Parker, Duration)>) -> Option<Launch> {
        let mut state = self.state.lock();
        let mut expiry = None;
        loop {
            // A thread lists itself idle only below, and every return from
            // here withdraws a listing, so only a thread that has waited in
            // this call can still be listed.
            if let Some(launch) = state.queue.pop_front() {
                if let Some((parker, _)) = idle
                    && expiry.is_some()
                {
                    state.withdraw(parker);
                }
                return Some(launch);
            }
            let Some((parker, keep_alive)) = idle else {
                break;
            };

            // A wait that ended without a task, because another thread took
            // it first or the wake was spurious, keeps its first deadline.
            let now = Instant::now();
            let deadline = *expiry.get_or_insert(now + keep_alive);
            if state.closed || now >= deadline {
                state.withdraw(parker);
                break;
            }

            // A spawn or closure that pops this thread from the list after the
            // lock is released notifies after this observation, so the wait
            // returns at once or is woken.
            if !state.parked.iter().any(|unparker| unparker.unparks(parker)) {
                state.parked.push(parker.unparker());
            }
            let seen = parker.observe();
            MutexGuard::unlocked(&mut state, || parker.park(seen, Some(deadline)));
        }

        state.seats -= 1;
        None
    }

    /// Stop counting a blocking thread once it has finished its final cleanup.
    fn exit(&self) {
        let mut state = self.state.lock();
        state.threads -= 1;
        self.settle(state);
    }
}

/// Count an accepted dedicated or blocking task until its cleanup finishes.
///
/// Retains only [`Workers`], allowing Shared and its storage hold to be released
/// before the count reaches zero.
struct ActiveWorker(
    /// Registry whose active count includes this reservation.
    Arc<Workers>,
);

impl Drop for ActiveWorker {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.active -= 1;
        self.0.settle(state);

        #[cfg(test)]
        tests::after_release(&self.0);
    }
}

/// Runner-wide services shared by pool, dedicated, and blocking workers.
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
    /// Failures of the workers the runner cannot run without, pool workers
    /// and the blocking I/O worker, which interrupt the root under either
    /// panic policy.
    failures: Panicker,
    /// Synchronized creation and closure of dedicated and blocking workers.
    workers: Arc<Workers>,
    /// Every live ordinary task, retained so the pool workers' cleanup can
    /// drop its future.
    tasks: Tasks,
    /// Metered storage with its metadata lock and directory hold.
    storage: MeteredStorage<Storage>,
    /// Metered native socket adapter.
    network: MeteredNetwork<Network>,
}

/// Task and runtime ownership transferred to the thread that runs a dedicated
/// or blocking task.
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

        utils::thread::spawn(self.cfg.thread_stack_size, move || {
            Worker::run_task(payload)
        });
    }

    /// Transfer a reserved blocking task and its cleanup responsibility to a
    /// blocking thread.
    fn submit(self: &Arc<Self>, task: BoxedTask, active: ActiveWorker) {
        let payload = Launch {
            task,
            shared: self.clone(),
            active,
        };
        self.workers.submit(payload, &self.cfg);
    }

    /// The blocking I/O worker's mailbox, starting the worker unless it runs.
    /// Returns once its ring exists, or `None` if it has been stopped or
    /// destroyed, or cannot start, after reporting a startup failure through
    /// the task panic policy. Callers waiting while a start fails then try
    /// again in turn. The caller runs a blocking task, whose reservation keeps
    /// [`Workers`] from stopping the worker meanwhile.
    fn blocking_io(self: &Arc<Self>) -> Option<Arc<Mailbox>> {
        // One caller starts the worker. The others find it listed, or find
        // that it has been stopped. Each blocking thread's worker keeps the
        // mailbox once it has it, so this runs about once per thread.
        let start = self.workers.io_start.lock();
        {
            let state = self.workers.state.lock();
            if state.io_stop {
                return None;
            }
            if let Some(io) = &state.io {
                return Some(io.clone());
            }
        }
        let (ready, started) = mpsc::channel();
        let shared = self.clone();
        let spawned = thread::Builder::new()
            .name("iouring-blk-io".into())
            .stack_size(self.cfg.thread_stack_size)
            .spawn(move || run_blocking_io(shared, ready));

        // A spawn failure goes through the panic hook, like a ring failure.
        let result = match spawned {
            Ok(_) => started
                .recv()
                .expect("the blocking I/O worker must report its startup before exiting"),
            Err(error) => Err(catch_unwind(AssertUnwindSafe(|| {
                panic!("failed to spawn thread: {error}")
            }))
            .expect_err("a spawn failure must panic")),
        };
        drop(start);
        match result {
            Ok(io) => Some(io),
            Err(panic) => {
                Panics::contain(|| self.panicker.notify(panic));
                None
            }
        }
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
/// blocking tasks may still run. The worker of a dedicated task closes when the
/// task ends. The I/O and sleeps a blocking task registered close when the task
/// ends, even when its thread then runs another blocking task. Detached sync
/// completion handles can be awaited on any thread.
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

        // Dedicated and blocking spawns reserve a worker before the factory
        // runs, so shutdown waits for them. Ordinary spawns only check that the
        // task set still accepts tasks.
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
        // A reserved worker remains counted through construction and launch,
        // including when the factory unwinds or shutdown closes the registry.
        let guard = FactoryGuard::new(&parent, metric);
        let future = f(self);

        // The execution wrapper takes over cleanup once the factory returns.
        let (future, handle) = Handle::init(
            future,
            guard.disarm(),
            shared.panicker.clone(),
            parent.clone(),
        );

        // A dedicated or blocking worker polls the future as its root. An
        // ordinary spawn becomes a task of the pool.
        if let Some(reservation) = reservation {
            if matches!(execution, Execution::Dedicated) {
                shared.launch(Box::pin(future), reservation);
            } else {
                shared.submit(Box::pin(future), reservation);
            }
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
        Rayon::new(
            ThreadPoolBuilder::new(parallelism).stack_size(self.shared.cfg.thread_stack_size),
        )
        .expect("the io_uring Rayon thread pool must build")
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
    /// waiting for a full batch of long polls. A pool worker limits its own
    /// sleep fires to its run queue's room, with a cap of one when the queue is
    /// full. Refiles and request deadlines still draw from the full expiry
    /// budgets. Cleared by a pass that leaves none of these behind. A pass that
    /// runs out of budget while draining a detached wheel bucket can leave its
    /// bound at or below its time with only later deadlines left to refile (see
    /// [`Wheel::bound`]), which sets this for a few more passes.
    ///
    /// [`Wheel::bound`]: super::wheel::Wheel::bound
    backlog: bool,
    /// This worker's share of the pending-operations gauge as last reported:
    /// the requests its driver tracked after its latest service pass or its
    /// closure.
    reported_pending: usize,
    /// False until kernel retirement and callback cleanup have finished.
    finished: bool,
    /// Idle spin policy, calibrated by the first drive and kept with what it
    /// has learned across the roots this worker drives.
    spinner: Option<Spinner>,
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
            reported_pending: 0,
            finished: false,
            spinner: None,
        };
        worker.scope = Some(Scope::install(local));
        worker
    }

    /// Create a worker and drive a stack-pinned root, retaining the worker for cleanup.
    ///
    /// The worker waits through `parker`, the only handle that can wait on its
    /// word. A pool worker must receive the parker [`Pool::new`] created for
    /// its index, and a dedicated worker can take a fresh one.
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
        let mut worker = Self::new(shared, local, parker);
        let output = worker.run_root(build, service);
        Ok((worker, output))
    }

    /// Create a blocking thread's worker on this thread, which has no ring and
    /// waits through `parker`. Its first I/O request starts the blocking I/O
    /// worker unless it runs, and every request goes there.
    fn ringless(shared: Arc<Shared>, parker: Parker) -> Self {
        let uplink = {
            let shared = shared.clone();
            Uplink::new(move || shared.blocking_io())
        };
        let local = Local::ringless(&parker, uplink);
        Self::new(shared, local, parker)
    }

    /// Drive a stack-pinned root, built by `build`, beside the optional
    /// service task, then close registration (see [`Self::run`]). Returns the
    /// root output, or `None` with the failure retained in the worker.
    fn run_root<F, Fut>(&mut self, build: F, service: Option<BoxedTask>) -> Option<Fut::Output>
    where
        F: FnOnce() -> Fut,
        Fut: Future,
    {
        let shared = self.shared.clone();
        let (mailbox, role) = {
            let local = self.local.borrow();
            (local.mailbox().clone(), local.role())
        };

        // Register the background service as an ordinary task before constructing
        // the separately polled root.
        if let Some(service) = service
            && let Err(service) =
                Task::register(service, &shared.tasks, Arc::downgrade(&shared.pool))
        {
            self.panics.run(|| service.clear());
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
            self.drive(root, &root_waker, shift.as_mut())
        }));
        let output = match result {
            Ok(output) => output,
            Err(panic) => {
                self.panics.retain(panic);
                None
            }
        };

        // Include work spawned by root destruction in the shutdown barrier.
        if role.owns_runner() {
            shared.workers.close();
        }
        self.begin_close();
        output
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

    /// Execute a blocking task on this thread's worker, or on a new worker when
    /// the thread has none, and report failures after the task's cleanup. The
    /// caller's [`Launch`] owns the task, shared services, and the task's
    /// reservation in drop order. Returns the worker, with every registration
    /// of the task closed, unless it failed and must not run another task.
    fn run_blocking(worker: Option<Self>, payload: Launch) -> Option<Self> {
        // Bind the reservation first so unwinding releases it last.
        let Launch {
            active,
            shared,
            task,
        } = payload;

        let result = catch_unwind(AssertUnwindSafe(|| {
            // The root keeps the same disposal boundary as an executing
            // spawned task.
            let root = TaskRoot { task: Some(task) };
            let mut worker = worker.map_or_else(
                || Self::ringless(shared.clone(), Parker::new()),
                |mut worker| {
                    worker.reopen();
                    worker
                },
            );
            let output = worker.run_root(|| root, None);

            // Close the task's registrations before another task can run
            // here. A worker that failed is destroyed here, before its failure
            // is reported, and is not reused.
            worker.recycle();
            if worker.panics.failed() {
                worker.cleanup();
            }
            worker.result(output)?;
            Ok(worker)
        }));

        // Reporting can run user code, such as a payload destructor. Its
        // failure must not end the thread, which still owns a seat.
        let worker = match result {
            Ok(Ok(worker)) => Some(worker),
            Ok(Err(panic)) | Err(panic) => {
                Panics::contain(|| shared.panicker.notify(panic));
                None
            }
        };

        // Runtime cleanup, failure publication, and the release of the
        // launch's Shared reference precede counter release. A worker that
        // runs another task keeps its own reference until its thread exits.
        drop(shared);
        drop(active);
        worker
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

        // Reuse the emptied batch while callbacks collect more work in Local.
        self.local.borrow_mut().swap_deferred(&mut self.deferred);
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
        // Keep queued messages until cleanup can apply or dispose of them
        // outside the local borrow. The inbox pops in send order, so the
        // closed mailbox's messages, sent after any the worker already took,
        // go beneath those.
        let mut messages = mailbox.close();
        messages.reverse();
        messages.append(&mut self.inbox);
        self.inbox = messages;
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
        self.retire();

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

    /// Close every registration of the root that a blocking thread's worker
    /// has just closed, as [`Self::cleanup`] does, but keep the worker, so it
    /// can reopen for another root.
    fn recycle(&mut self) {
        let retirement = RetirementGuard;
        self.retire();
        mem::forget(retirement);
    }

    /// Reopen a recycled blocking thread's worker for another root, with a new
    /// mailbox and new timers, so that whatever the previous root left behind
    /// finds its worker closed.
    fn reopen(&mut self) {
        self.local.borrow_mut().reopen(&self.parker);
        self.backlog = false;
    }

    /// Close the worker, cancel observers, and drive the driver until every
    /// request has retired, retaining callback failures. The caller arms a
    /// [`RetirementGuard`] for the whole call. Repeated calls find nothing
    /// left to retire.
    fn retire(&mut self) {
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

        // Closing the driver below subsumes queued I/O cancellations and
        // releases. Discard queued forwarding messages so their receivers
        // observe closure. A write, sync, or resize that a blocking task handed
        // over is registered from its task's view, so the blocking I/O worker
        // admits it, in send order, to finish below. Discarding any other
        // admission lets its receiver observe closure. Senders and requests
        // can run callbacks on drop, so destroy these messages outside the
        // local borrow, and retain a panic like any deferred callback's.
        while let Some(message) = self.inbox.pop() {
            match message {
                Message::Admit(admission) if admission.retains() => {
                    self.local.borrow_mut().accept(*admission);
                }
                message => self.panics.run(|| drop(message)),
            }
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
    /// backlog, report the requests still pending, and return whether kernel
    /// service was deferred to an idle wait.
    fn service(&mut self, defer_kernel_service: bool) -> bool {
        let Service {
            kernel_deferred,
            behind,
            pending,
        } = self.local.borrow_mut().service(defer_kernel_service);
        self.backlog = behind;
        self.report_pending(pending);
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
    /// pool's global queue every [`Config::with_global_queue_interval`] calls,
    /// otherwise the oldest runnable in this worker's run queue, otherwise a
    /// share of the global queue. An empty global take falls back to the run
    /// queue. `shift` must be this pool worker's, and the caller must hold no
    /// Local borrow.
    // The drive loop is instantiated in the caller's crate, so the common case
    // is inlined there and the global queue sits behind a call.
    #[inline]
    #[must_use]
    fn next_runnable(&self, shift: &mut Shift<'_>) -> Option<Runnable> {
        match shift.step(|| self.local.borrow_mut().ready_mut().pop()) {
            Pick::Ready(runnable) => Some(runnable),
            Pick::Empty => None,
            Pick::Global => Self::take_global(&self.local, shift),
        }
    }

    /// Take a share of the global queue through `shift`, falling back to the
    /// run queue, with Local borrowed only inside. `local` must be an
    /// unborrowed pool worker of `shift`'s pool.
    #[inline(never)]
    #[must_use]
    fn take_global(local: &RefCell<Local>, shift: &Shift<'_>) -> Option<Runnable> {
        shift.take_global(local.borrow_mut().ready_mut())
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
        let (pool, index) = match role {
            Role::Pool(index) => (Some(&*shared.pool), Some(index)),
            Role::Dedicated => (None, None),
        };
        let owner = shared.tasks.id();

        // A pool worker's part in searching and waking. Dropped on every
        // return and unwind of this loop, it withdraws a live idle publication
        // and returns a held search count before the caller destroys the root.
        let mut searcher = index.map(|index| shared.pool.searcher(index));

        // Calibrate with the spin's own condition: a spin ends once any
        // notification moves the worker's word. A worker that drives another
        // root keeps its calibration.
        if self.spinner.is_none() {
            let spinner = Spinner::new(&shared.cfg.idle_spinner, || {
                self.parker.moved(self.seen_seq)
            });
            self.spinner = Some(spinner);
        }
        let max_spin = Duration::from_micros(
            shared
                .cfg
                .idle_spinner
                .max_budget_us
                .try_into()
                .unwrap_or(u64::MAX),
        );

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
            if let (Some(pool), Some(searcher), Some(shift)) = (pool, &mut searcher, &mut shift) {
                // While the latest pass left work behind (see
                // `Worker::backlog`), a slice of polling ends the batch, so
                // budgeted passes keep pace however long each poll runs.
                let slice_end = self.backlog.then(|| Instant::now() + BACKLOG_SLICE);

                for _ in 0..BATCH_SIZE {
                    let Some(runnable) = self.next_runnable(shift) else {
                        break;
                    };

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
                            pool.enqueue(self.local.borrow_mut().ready_mut(), runnable);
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
                // Pending must not clear a wake caused by the root itself.
                if let Poll::Ready(output) = root.as_mut().poll(&mut cx) {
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
                let spinner = self
                    .spinner
                    .as_mut()
                    .expect("the drive loop calibrates the spinner before its turns");
                if (near_deadline || !spinner.spin(|| self.parker.moved(seen)))
                    && let Some(duration) = self.parker.park(seen, deadline)
                {
                    spinner.on_wake(duration);
                }

                // End this publication even when spinning or a notification
                // avoided blocking. The next park needs a fresh publication.
                if let Some(searcher) = &mut searcher {
                    searcher.finish_park();
                }
            }

            // The wait may have lasted long, and the next polls precede the
            // next service pass, so a first poll in between must not take a
            // sleep created before the wait to be ahead. Marking the service
            // time stale leaves the clock read to such a poll, so a turn that
            // only repolls registered sleeps reads no clock for them.
            self.local.borrow_mut().mark_clock_stale();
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
    /// Start pool worker `index` with `parker`, the parker [`Pool::new`]
    /// returned for it, and wait until it has created its io_uring ring. Every
    /// failure of a started worker fails the runner (see [`fail_runner`]),
    /// which interrupts the root while it runs. The runner collects a later one
    /// after joining the pool.
    ///
    /// Worker zero starts every other worker this way, in index order, after
    /// it enters the shutdown barrier. Panics with a startup failure, after
    /// which worker zero's cleanup stops the workers already started.
    fn start(&mut self, shared: &Arc<Shared>, index: usize, parker: Parker) {
        #[cfg(test)]
        let _fault = tests::before_pool_worker(shared, index);
        let (ready, started) = mpsc::channel();
        let shared = shared.clone();
        let handle = thread::Builder::new()
            .name(format!("iouring-pool-{index}"))
            .stack_size(shared.cfg.thread_stack_size())
            .spawn(move || run_pool_worker(shared, index as u32, parker, ready))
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

/// Run pool worker `index` on its own thread until worker zero stops the
/// pool. Reports readiness, or the startup failure, through `ready`.
///
/// Once started, the worker fails the runner with every failure (see
/// [`fail_runner`]). A failure that ends the worker early goes before cleanup,
/// since cleanup waits for the pool to close, which happens only once worker
/// zero's root ends.
fn run_pool_worker(
    shared: Arc<Shared>,
    index: u32,
    parker: Parker,
    ready: mpsc::Sender<Result<(), Panic>>,
) {
    // Kept beyond the worker, so a failure reported after its cleanup can
    // still wake worker zero's root.
    let failures = shared.failures.clone();
    let pool = shared.pool.clone();

    // Readiness is sent only once the worker exists with its io_uring ring and
    // TLS. The sender is kept until then so a startup failure can be returned.
    let mut ready = Some(ready);
    let result = catch_unwind(AssertUnwindSafe(|| {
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
            fail_runner(&failures, &pool, panic);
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
        None => fail_runner(&failures, &pool, panic),
    }
}

/// Send `panic`, a failure of a worker the runner cannot run without, to the
/// worker failures, and wake worker zero's root, which takes the failure
/// before its next poll. Only the first failure is delivered, and destroying a
/// later one cannot unwind out of the worker's thread.
fn fail_runner(failures: &Panicker, pool: &Pool, panic: Panic) {
    Panics::contain(|| failures.notify(panic));
    let _ = pool.mailbox(0).send(Message::WakeRoot);
}

/// Run blocking tasks on this thread, oldest queued first, until none is
/// queued and `workers` has closed, the thread has waited idle for its
/// keep-alive, or it has no worker to wait with because its worker failed.
/// The thread keeps its worker, which has no ring, between tasks, and destroys
/// it before it stops counting in `workers`.
fn run_blocking_thread(workers: Arc<Workers>) {
    // Declared first, so the thread stops counting last, unwinding included.
    let _thread = BlockingThread(workers.clone());
    let mut worker: Option<Worker> = None;
    while let Some(payload) = workers.next(
        worker
            .as_ref()
            .map(|worker| (&worker.parker, worker.shared.cfg.blocking_keep_alive)),
    ) {
        // A failure that escapes the task's own boundaries ends the worker,
        // not the thread, which must come back for queued tasks or give up its
        // seat.
        let previous = worker.take();
        worker = Panics::contain(|| Worker::run_blocking(previous, payload)).flatten();
    }

    #[cfg(test)]
    tests::before_blocking_exit(&workers);

    // A failure of the final cleanup is reported like one during a task.
    if let Some(mut worker) = worker {
        worker.cleanup();
        if let Some(panic) = worker.take_panic() {
            let shared = worker.shared.clone();
            drop(worker);
            Panics::contain(|| shared.panicker.notify(panic));
        }
    }
}

/// Count a blocking thread in [`Workers`] until it exits.
struct BlockingThread(
    /// Registry whose thread count includes this thread.
    Arc<Workers>,
);

impl Drop for BlockingThread {
    fn drop(&mut self) {
        self.0.exit();
    }
}

/// Run the blocking I/O worker on its own thread until [`Workers`] stops it.
/// Reports its mailbox, once listed in [`Workers`], or the startup failure,
/// through `ready`.
///
/// The worker runs no task. Its root only waits to be stopped while the worker
/// performs the I/O that blocking threads' workers hand it. Once started, the
/// worker fails the runner with every failure, like a pool worker, since
/// blocking tasks cannot perform I/O without it. It unlists itself only once
/// destroyed, after reporting any failure, so shutdown waits for its cleanup,
/// and no other starts afterwards.
fn run_blocking_io(shared: Arc<Shared>, ready: mpsc::Sender<Result<Arc<Mailbox>, Panic>>) {
    // Declared first, so the worker is unlisted last, unwinding included.
    let mut listed = None;

    // Kept beyond the worker, so a failure reported after its cleanup still
    // reaches the runner.
    let workers = shared.workers.clone();
    let failures = shared.failures.clone();
    let pool = shared.pool.clone();

    // The sender is kept until the worker is listed, so a startup failure can
    // be returned.
    let mut ready = Some(ready);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (mut worker, _) = Worker::run(
            shared,
            Role::Dedicated,
            Parker::new(),
            || {
                // The worker exists with its io_uring ring and TLS, so blocking
                // threads can hand it requests from now on.
                let local = Local::current().expect("the worker must be installed");
                let mailbox = local.borrow().mailbox().clone();
                listed = Some(BlockingIo::list(&workers, mailbox.clone()));
                let _ = ready.take().unwrap().send(Ok(mailbox));

                // The registry wakes the root through this worker's mailbox
                // once it stops the worker.
                poll_fn(|_| {
                    if workers.state.lock().io_stop {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
            },
            None,
        )?;

        // A failure that ended the drive loop is reported before cleanup,
        // which finishes the writes, syncs, and resizes handed over.
        if let Some(panic) = worker.take_panic() {
            fail_runner(&failures, &pool, panic);
        }
        worker.cleanup();
        Ok::<_, Panic>(worker.take_panic())
    }));
    let panic = match result {
        Ok(Ok(None)) => return,
        Ok(Ok(Some(panic))) | Ok(Err(panic)) | Err(panic) => panic,
    };

    match ready {
        // The runner may return once the starter has the failure, so release
        // the runner's state first. The send fails only if the starter is
        // gone, and then the payload is leaked rather than dropped, since its
        // destructor may panic.
        Some(ready) => {
            drop((workers, failures, pool));
            if let Err(error) = ready.send(Err(panic)) {
                mem::forget(error);
            }
        }

        // A failure during cleanup, or one that escaped the worker, reaches
        // the runner the same way as one that ended the drive loop.
        None => fail_runner(&failures, &pool, panic),
    }
}

/// List the blocking I/O worker in [`Workers`] until it has been destroyed.
struct BlockingIo(
    /// Registry that lists the worker's mailbox.
    Arc<Workers>,
);

impl BlockingIo {
    /// List `mailbox`, the blocking I/O worker's, in `workers`.
    fn list(workers: &Arc<Workers>, mailbox: Arc<Mailbox>) -> Self {
        workers.state.lock().io = Some(mailbox);
        Self(workers.clone())
    }
}

impl Drop for BlockingIo {
    fn drop(&mut self) {
        // A worker that ended early has failed the runner, so none replaces
        // it, and blocking tasks' I/O finds the worker closed.
        let mut state = self.0.state.lock();
        state.io = None;
        state.io_stop = true;
        self.0.settle(state);
    }
}

/// Native io_uring runner executing ordinary tasks on a pool of workers, the
/// first on its calling thread.
///
/// The root future doesn't have to be Send and always runs on the calling
/// thread. Ordinary spawned futures run on whichever pool worker takes them,
/// dedicated ones on threads of their own, and blocking ones on blocking
/// threads. The runner waits for every pool worker, the cleanup of dedicated
/// and blocking tasks, every blocking thread's worker, and retained writes,
/// syncs, and resizes before returning or resuming a panic. Native
/// thread-local destruction may follow.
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

        // A pool worker or the blocking I/O worker that fails interrupts the
        // root even when task panics are caught, since the runner cannot run
        // without it. The worker wakes the root, which takes the failure
        // before each poll. The receiver outlives the root, so a failure after
        // the root completes still fails the runner.
        let (failures, mut worker_failures) = Panicker::new(false);

        // Pool::new creates every pool worker's parker, its mailbox, and the
        // unparker the idle state wakes it through before any worker starts, so
        // a push can wake any of them from the first spawn on. Each worker
        // starts with the parker the pool created for it.
        let (pool, parkers) = Pool::new(self.cfg.worker_threads);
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
            failures,
            workers: Arc::new(Workers::default()),
            tasks: Tasks::new(workers),
            storage,
            network,
        });

        let label = Label::root();
        shared.metrics.tasks_spawned.get_or_create(&label).inc();

        let metric = MetricHandle::new(shared.metrics.tasks_running.get_or_create(&label).clone());
        let tree = Tree::root();
        let context_shared = shared.clone();
        let context_tree = tree.clone();

        let mut threads = Threads::default();

        // The root factory needs TLS installed so it can synchronously spawn or
        // register work, and it runs only once every pool worker has started.
        // Task panics interrupt the root inside the worker failure check, so
        // they are observed only until the root completes, before its state is
        // destroyed.
        let output = Worker::run(
            shared.clone(),
            Role::Pool(0),
            parker,
            || {
                for (index, parker) in (1..).zip(parkers) {
                    threads.start(&shared, index, parker);
                }
                let root = tasks.interrupt(f(Context {
                    name: label.name().to_string(),
                    attributes: Vec::new(),
                    shared: context_shared,
                    tree: context_tree,
                    execution: Execution::default(),
                }));
                let failures = &mut worker_failures;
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
            if let Some(panic) = worker_failures.try_take() {
                worker.panics.retain(panic);
            }

            #[cfg(test)]
            tests::before_workers_wait();

            // Dedicated worker cleanup may depend on resources released by pool
            // task disposal or I/O retirement, so drain the pool first. The
            // blocking I/O worker stops only once every blocking task is gone,
            // and reports any failure before shutdown finds it gone.
            shared.workers.wait();
            if let Some(panic) = worker_failures.try_take() {
                worker.panics.retain(panic);
            }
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
