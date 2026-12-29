//! Worker execution and runner-wide lifecycle.
//!
//! A pool of workers ([`pool`]) polls ordinary tasks, worker zero on the
//! calling thread and the others on threads of their own named
//! `iou-pool-{index}`. Each dedicated task gets a separate thread and io_uring
//! ring. Blocking tasks run one at a time on blocking threads, each as the root
//! of its blocking worker, which has no ring and whose I/O the blocking I/O
//! worker performs. All workers share configuration and services through
//! [`Shared`], while execution state stays in each worker's [`Local`].
//!
//! ## Layout
//!
//! This module holds the runner, each worker's shared turn (poll, service,
//! park) and shutdown core, [`Launch`], [`Resident`], and [`Shared`]. Three
//! child modules hold the state and lifecycle specific to each worker kind:
//!
//! - [`pool`]: pool workers' OS threads ([`pool::Threads`]), ordinary-task
//!   polling, stealing, and pool shutdown cleanup.
//! - [`dedicated`]: dedicated tasks' launch gate ([`dedicated::Gate`]) and
//!   thread launch.
//! - [`blocking`]: the blocking pool ([`blocking::Pool`]), blocking threads and
//!   their blocking workers, and the blocking I/O worker
//!   ([`blocking::IoWorker`]).
//!
//! [operation](super::operation) holds the futures that the storage and network
//! adapters await. These build on two directories:
//!
//! - [engine](super::engine): one worker's ring and the requests on it, the
//!   deferred callback batch, the mailbox, the futex parker, and the proxy
//!   that hands a blocking task's requests to the blocking I/O worker.
//! - [sched](super::sched): tasks and their wakers, run queues, the pool and
//!   its idle protocol, sleep timers, and the state each worker thread owns.
//!
//! In production the scheduler depends on the engine. Both use the
//! [slab](super::slab) and [wheel](super::wheel) containers and the panic
//! boundary in [panics](super::panics). [spinner](super::spinner) sets the spin
//! policy of an idle worker. The runner calibrates one spinner at startup, and
//! each worker drives with a clone.
//!
//! ## State and ownership
//!
//! ```text
//! Context
//!   +-- Shared (Arc) <-------------------------- Worker.shared
//!   |     +-- Config, metrics, stop/panic signals
//!   |     +-- Spinner (calibrated at startup, cloned by each worker)
//!   |     +-- Network, Storage
//!   |     +-- Pool <--------------------------- task headers (Weak)
//!   |     |     +-- each pool worker's mailbox and timers
//!   |     |     +-- Queues (global queue, shared ends of the run queues)
//!   |     |     +-- Idle (idle set, search count, unparkers)
//!   |     |     `-- shutdown barrier
//!   |     +-- Tasks (every live ordinary task, for teardown)
//!   |     +-- dedicated::Gate <---------- dedicated::Reservation
//!   |     |     `-- State (closed flag, live dedicated task count)
//!   |     +-- blocking::Pool <----------- blocking::Reservation, ThreadGuard
//!   |     |     `-- State (closed flag, reservation, slot and thread counts,
//!   |     |           idle blocking threads, queued blocking tasks,
//!   |     |           thread name numbers)
//!   |     `-- the blocking I/O worker's mailbox
//!   `-- supervision tree
//!
//! Worker (at most one installed per thread)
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
//!   |     +-- Driver (none on a blocking worker, taken at retirement)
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
//! [`Scope`] installs checked thread-local access while the worker runs a root
//! and cleans up after it. Task polls, callbacks, and user destructors run
//! outside local borrows. [`Worker::callbacks`] swaps the local [`Deferred`]
//! batch into the worker before running it, so callbacks can reenter [`Local`]
//! and append another batch.
//!
//! The root is pinned separately and passed to [`Worker::drive`]. A dedicated
//! or blocking worker runs that task as its root. A blocking task's root
//! also keeps the proxy that hands its I/O to the blocking I/O worker in a
//! thread-local of its own (see [`super::engine::proxy`]). Pool workers after
//! worker zero run a root that ends when worker zero stops the pool, and the
//! blocking I/O worker runs one that ends when the runner stops it
//! ([`blocking::IoWorker::stop`]).
//!
//! ## Task placement
//!
//! Factories run on the spawning caller. Registration allocates an ordinary
//! task and retains it in [`Tasks`] on the caller's thread, then delivers its
//! first runnable. A pool worker keeps it when it is the pool's only worker,
//! or when nothing else is queued there and it is the first spawn of the poll
//! running there, or a spawn outside any poll. While the pool's global queue
//! looks empty, a later spawn of a poll, normally the second, takes back a
//! marked task still queued alone, normally the first, and pushes both into
//! that queue as a pair, which wakes up to two parked workers. A lone spawn is
//! marked, and so is a task that a poll woke. Takes return the pair one task at
//! a time if its push still found the queue empty. Every other spawn, including
//! one from a busy pool worker, goes to the global queue alone, which wakes a
//! parked worker.
//!
//! A wake queues the task in the run queue of the pool worker that wakes it. A
//! wake from outside the pool or on a closing worker pushes it into the global
//! queue, which any pool worker takes from. A wake of a running task leaves
//! requeueing to its poller. A queued task can still move, to the global queue
//! when its run queue overflows or to a worker that steals it, as the
//! [pool](super::sched::pool) describes.
//!
//! A push that leaves two or more queued runnables offers them to a parked
//! worker unless an existing search count covers finding or handing on that
//! work. A wake from inside a task or root poll marks the runnable and offers
//! it even while alone, so it can run while the waking poll continues. Once a
//! spawned future has returned ready, no later wake of its poll does either,
//! such as those its final destruction makes and that of its joiner, which the
//! worker usually polls next. A lone spawn is marked for peers already looking
//! for work. A count can belong to a searching worker or to a wake that has
//! reserved it but has yet to claim a worker.
//!
//! ```text
//! ordinary spawn:
//!   check Tasks --> factory --> Task::register
//!     +-- pool worker alone, or quiet on its poll's first spawn --> run queue
//!     +-- later spawn of a poll, a marked task still queued alone, and the
//!     |     global queue looks empty --> both, as a pair --> global queue
//!     `-- otherwise --> global queue --> any pool worker
//!                                          +-- first: poll
//!                                          `-- rest: run queue, none from
//!                                              a pair pushed while empty
//!
//! dedicated spawn:
//!   dedicated::Gate::reserve --> factory --> dedicated::launch
//!                                              +-- closed --> abort, drop unpolled
//!                                              `-- open --> new thread
//!                                                             |
//!                                                             v
//!                                                        Launch::run
//!                                                             |
//!                                                             v
//!                                                  drop dedicated::Reservation
//!
//! blocking spawn:
//!   blocking::Pool::reserve --> factory --> blocking::Pool::submit
//!                                             +-- closed --> abort, drop unpolled
//!                                             `-- open --> queue, then wake an idle thread
//!                                                          or start one below the limit
//!                                                                 |
//!                                                                 v
//!                                     a blocking thread takes the oldest queued task
//!                                                                 |
//!                                                                 v
//!                                              Launch::run (blocking worker, no ring)
//!                                                                 |
//!                                                                 v
//!                          drop blocking::Reservation --> next queued task, or wait idle
//! ```
//!
//! A dedicated or blocking spawn's reservation ([`dedicated::Reservation`] or
//! [`blocking::Reservation`]) keeps its launch counted from before factory
//! construction until worker cleanup and failure reporting finish. It retains
//! only its own barrier ([`dedicated::Gate`] or [`blocking::Pool`]), allowing
//! the launch's [`Shared`] owners to be released first. A blocking thread keeps
//! its own reference to [`Shared`] until it exits, and [`blocking::Pool`]
//! counts the thread until then.
//!
//! A blocking thread runs one blocking task at a time as the root of its
//! blocking worker, which closes every registration of the task when the task
//! ends, as a dedicated worker does. Before the thread waits for another task,
//! [`Worker::renew`] gives the worker a new [`Local`], so each task has its own
//! mailbox, timers and root waker, and the I/O handles, sleeps and wakers that
//! a task left behind find theirs closed. A worker that fails is replaced by a
//! new one. [`blocking`] describes how blocking threads wait for tasks.
//!
//! An uncached read can wait for its direct descriptor before registering
//! with the worker that resumes it. Other I/O and sleeps register directly
//! with the worker that first polls them. In either case a blocking worker
//! hands its I/O to the blocking I/O worker.
//!
//! I/O on a worker's own ring is observed on that worker until its first poll on
//! another thread, which has the worker forward the result through a channel
//! that every later poll uses. A blocking task's I/O is observed through such a
//! channel from registration on, since no thread that polls it owns the ring
//! that performs it. Later polls of a sleep use its registering worker's timers
//! even on another thread. A drop on that worker queues removal while the
//! worker is open. Otherwise the drop removes the registration directly (see
//! [`super::sched::timers`]). Mailboxes carry root wakes, the observation
//! transfers and cancellations of I/O, and the admissions and releases of
//! blocking tasks' I/O.
//!
//! Each turn polls a bounded batch of tasks and checks the root's wake flag,
//! services I/O and timers, and applies a bounded batch of mailbox messages.
//! Deferred callbacks run between these phases. A turn observes its worker's
//! word after the polls and before it checks any source of work. A pool
//! worker's batch lasts about [`pool::BATCH_TIME`] and at most 64 polls, and
//! less if a deadline comes due or the latest service pass left work behind
//! (see [`Worker::poll_pool`]). Its service also expires the due timers of a
//! peer stalled in a long poll (see [`super::sched::timers`]).
//!
//! A pool worker looks at the global queue first at least once every
//! [`Config::with_global_queue_interval`] picks, and sooner when its polls are
//! long, aiming for a look every [`GLOBAL_CHECK`] of polling. On other picks it
//! tries the global queue if its run queue is empty and the global mirror is
//! nonzero. Taking a share returns one runnable to poll next and queues the
//! rest in the run queue, no more than it has room for and no more than would
//! fill it to half. A pool worker that finds both queues empty after a service
//! pass tries to steal before parking, or relies on workers already holding
//! search counts when the search cap refuses it.
//!
//! [`GLOBAL_CHECK`]: super::sched::pool::GLOBAL_CHECK
//!
//! Before parking, the worker checks readiness again because polls and
//! callbacks can produce more work. Pool workers coordinate through
//! [`Searcher`], and every worker waits through the [`Parker`] it starts with.
//! See [`super::sched::idle`] for parking order.
//!
//! A held search count suppresses kicks, so a worker returns it before user
//! code and before another turn without parking, except to serve its own work
//! between two searches. Every drive-loop exit, including unwinding, withdraws
//! any live idle publication and returns a held count before root destruction.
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
//! close dedicated gate, blocking pool, task set, and global queue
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
//!                                  take a worker failure the root missed
//!                                                    |
//!                                                    v
//!                                  wait for dedicated gate (no live tasks)
//!                                  and blocking pool (no reservations or threads)
//!                                                    |
//!                                                    v
//!                                  stop the blocking I/O worker, which drains
//!                                  and destroys itself, and join it
//!                                                    |
//!                                                    v
//!                                  take a worker failure sent meanwhile
//!                                                    |
//!                                                    v
//!                                  stop new storage jobs and drain the
//!                                  storage pool, including queued closes
//!                                                    |
//!                                                    v
//!                                        return result or resume panic
//! ```
//!
//! No pool worker closes its mailbox, its timers or its io_uring ring until
//! every pool worker has drained the set and finished its last poll, since a
//! task polled on one worker can hold registrations on another. That worker's
//! mailbox forwards the results of its requests, and a sleep polled in its
//! closed timers before its deadline panics. A solo worker closes its mailbox
//! once its root is gone.
//!
//! Closing the dedicated gate and the blocking pool also refuses dedicated and
//! blocking spawns whose factories return afterwards, dropping them unpolled
//! on their callers without starting a thread, and wakes the idle blocking
//! threads, which exit. A blocking thread still running a task, or started for
//! a task queued before the blocking pool closed, takes queued tasks until
//! none remain, then exits. Each blocking thread releases its reference to
//! [`Shared`] before the runner stops waiting for it. Its native thread-local
//! destructors may still run after the runner returns.
//!
//! The blocking I/O worker keeps running while blocking tasks run, the pool's
//! shutdown included. Once every blocking thread has exited, nothing can hand
//! it another request, so the runner stops it. Its cleanup finishes the
//! requests it holds, and it destroys itself, with its reference to [`Shared`],
//! before the runner joins it.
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
//! channel (see [`fail_runner`]), then wakes worker zero's root, which takes
//! the failure before its next poll and unwinds with it, whether or not task
//! panics are caught. A worker that fails while the pool runs reports before
//! its cleanup, since cleanup waits for the pool to close, which needs the root
//! to end. The channel outlives the root. The runner takes a failure sent
//! after the root completes once it has joined the pool workers, or, if the
//! failure comes later, once it has stopped and joined the blocking I/O
//! worker. Only the first failure is delivered.
//!
//! The blocking I/O worker reports its failures the same way, since blocking
//! tasks cannot perform I/O without it, and none replaces it. It starts with
//! the pool workers, and a failure to start it fails the runner the same way. A
//! failed blocking I/O worker closes its mailbox, so I/O that blocking tasks
//! still running register from then on fails at once. Its operation resolves to
//! [`Error::Closed`], which the storage and network adapters report as their
//! operation's error, such as [`Error::WriteFailed`] for a write. It admits the
//! writes, syncs, and resizes still queued in its mailbox in send order, since
//! their tasks registered them, and finishes them with the requests it already
//! holds.

use super::{
    engine::{
        deferred::Deferred,
        mailbox::{Mailbox, Message},
        park::Parker,
    },
    panics::{Panic, Panics},
    sched::{
        idle::{MAX_WORKERS, Park, Searcher},
        local::{Local, Role, RootWaker, Scope, Service, Snapshot},
        pool::{Pool, Shift},
        task::{Finishing, Task, with_root_poll},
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
    utils::{
        self, FactoryGuard, MetricHandle, Panicker, signal::Stopper, supervision::Tree,
        thread::ThreadStartHook,
    },
};
use commonware_macros::select;
use commonware_parallel::{Rayon, RayonPools, rayon::ThreadPoolBuilder};
use commonware_utils::{NZDuration, NZU32, NZUsize, NonZeroDuration, sync::Mutex, sys_rng};
use rand_core::{Rng, TryCryptoRng, TryRng};
use std::{
    cell::RefCell,
    convert::Infallible,
    env,
    future::{Future, poll_fn},
    mem,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    num::{NonZeroU32, NonZeroUsize},
    ops::RangeInclusive,
    panic::{AssertUnwindSafe, RefUnwindSafe, catch_unwind, resume_unwind},
    path::PathBuf,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::{Context as TaskContext, Poll, Waker},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

/// Maximum task polls or mailbox messages processed before yielding to other work.
const BATCH_SIZE: usize = 64;

/// Pinned future polled as the root of a dedicated or blocking worker, or the
/// runner's service task before it becomes a [`Task`].
type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Configuration for the native io_uring runtime.
///
/// A pool of [`Self::with_worker_threads`] workers polls ordinary tasks, the
/// first on the thread calling [`crate::Runner::start`]. Each dedicated task
/// receives a fresh thread and io_uring ring. Blocking tasks run on up to
/// [`Self::with_max_blocking_threads`] threads without rings, whose I/O one
/// blocking I/O worker performs on its own ring. Shutdown completes retained
/// writes, syncs, and resizes without a configured time limit.
///
/// Ring-backed I/O in a blocking task is therefore slower than in an ordinary
/// or dedicated task. Each operation goes to the blocking I/O worker's thread
/// and its result comes back, which adds a few to tens of microseconds
/// depending on whether the two threads are spinning or asleep, and blocking
/// tasks share that worker's ring and storage queue depth. Keep I/O-heavy work
/// off blocking tasks.
///
/// Synchronous filesystem calls use a separate pool of ringless threads.
/// [`Self::with_max_storage_threads`] sets the limit and
/// [`Self::with_storage_keep_alive`] controls when idle threads retire.
#[derive(Clone)]
pub struct Config {
    /// Pool workers, including the calling thread.
    worker_threads: NonZeroUsize,
    /// Most blocking threads that may exist at once, defaulting to 512.
    max_blocking_threads: NonZeroU32,
    /// Blocking threads started with the runner and kept while idle, defaulting
    /// to 0.
    min_blocking_threads: u32,
    /// How long a blocking thread beyond the minimum waits idle for another
    /// task before it exits, defaulting to 10 seconds.
    blocking_keep_alive: NonZeroDuration,
    /// Maximum number of threads for synchronous filesystem calls.
    max_storage_threads: NonZeroU32,
    /// Idle lifetime of surplus filesystem threads.
    storage_keep_alive: NonZeroDuration,
    /// A busy pool worker looks at the global queue first at least once every N
    /// polls, defaulting to 31.
    global_queue_interval: NonZeroU32,
    /// SQ entries of each worker's ring, defaulting to 1024, or 128 in tests.
    ring_size: NonZeroU32,
    /// Storage operations each worker keeps in flight, defaulting to 1024.
    storage_queue_depth: NonZeroU32,
    /// Idle spinning policy, shared by all workers.
    idle_spinner: SpinnerConfig,
    /// Stack size for pool, dedicated, blocking, blocking I/O, and Rayon
    /// threads.
    thread_stack_size: usize,
    /// Hook that each thread the runtime creates runs as it starts, unset by
    /// default.
    thread_start_hook: ThreadStartHook,
    /// Whether spawned-task panics and the failures of dedicated and blocking
    /// workers are caught. Task-disposal panics during worker execution
    /// are contained with either setting.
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
    connect_timeout: NonZeroDuration,
    /// Whole-call send and receive deadline, defaulting to 60 seconds.
    read_write_timeout: NonZeroDuration,
    /// Network receive buffering capacity, defaulting to 64 KiB.
    read_buffer_size: usize,
}

impl Config {
    /// Return the default runtime configuration with a generated temporary directory.
    pub fn new() -> Self {
        let suffix = sys_rng().next_u64();

        Self {
            worker_threads: NZUsize!(2),
            max_blocking_threads: NZU32!(512),
            min_blocking_threads: 0,
            blocking_keep_alive: NZDuration!(Duration::from_secs(10)),
            max_storage_threads: NZU32!(32),
            storage_keep_alive: NZDuration!(Duration::from_secs(10)),
            global_queue_interval: NZU32!(31),
            ring_size: if cfg!(test) {
                NZU32!(128)
            } else {
                NZU32!(1024)
            },
            storage_queue_depth: NZU32!(1024),
            idle_spinner: SpinnerConfig::default(),
            thread_stack_size: utils::thread::system_thread_stack_size(),
            thread_start_hook: ThreadStartHook::default(),
            catch_panics: false,
            storage_directory: env::temp_dir().join(format!("commonware_iouring_runtime_{suffix}")),
            storage_blob_layouts: BlobLayout::ALL,
            tcp_nodelay: Some(true),
            zero_linger: true,
            connect_timeout: NZDuration!(Duration::from_secs(10)),
            read_write_timeout: NZDuration!(Duration::from_secs(60)),
            read_buffer_size: 64 * 1024,
        }
    }

    /// Set the number of pool workers, including the calling thread. Defaults
    /// to 2.
    ///
    /// Must be at most 64. Each worker has its own io_uring ring. Dedicated and
    /// blocking threads and the blocking I/O worker are additional to this
    /// count.
    pub const fn with_worker_threads(mut self, workers: NonZeroUsize) -> Self {
        self.worker_threads = workers;
        self
    }

    /// Set the maximum number of threads that run blocking tasks at once.
    /// Defaults to 512.
    ///
    /// A blocking task runs on an idle blocking thread, or on a new one while
    /// fewer than this many exist. Otherwise it waits for a blocking thread to
    /// finish its task. Blocking threads take waiting tasks in the order their
    /// spawns queue them, once their task factories have returned. A task
    /// aborted while it waits ends, and destroys its captures, only once a
    /// thread takes it. Idle blocking threads beyond
    /// [`Self::with_min_blocking_threads`] exit after
    /// [`Self::with_blocking_keep_alive`]. A blocking task that waits for
    /// another blocking task, including the one that
    /// [`crate::Resolver::resolve`] spawns, keeps its thread while it waits, so
    /// this many such waits at once deadlock. Dedicated tasks, and the blocking
    /// I/O worker that performs the ring-backed I/O of blocking tasks (see
    /// [`Config`]), run on threads of their own outside this limit.
    ///
    /// A spawn panics in its caller if the thread it needs cannot be created,
    /// as a dedicated spawn does. It does so even while other blocking threads
    /// run, rather than leave the task to wait for one of them, since their
    /// tasks may never end or may wait for this one.
    pub const fn with_max_blocking_threads(mut self, threads: NonZeroU32) -> Self {
        self.max_blocking_threads = threads;
        self
    }

    /// Set how many blocking threads the runner keeps while they are idle.
    /// Defaults to 0.
    ///
    /// Must not exceed [`Self::with_max_blocking_threads`]. The runner starts
    /// this many blocking threads before it builds its root, and an idle
    /// blocking thread exits after [`Self::with_blocking_keep_alive`] only
    /// while more than this many exist, so up to this many blocking tasks can
    /// start at once without creating a thread. Shutdown stops them like any
    /// other blocking thread.
    pub const fn with_min_blocking_threads(mut self, threads: u32) -> Self {
        self.min_blocking_threads = threads;
        self
    }

    /// Set how long a blocking thread waits idle for another task before it
    /// exits, while more than [`Self::with_min_blocking_threads`] blocking
    /// threads exist. Defaults to 10 seconds.
    ///
    /// The wait starts when the thread finds no queued task. A spawn wakes the
    /// most recently idle thread first, so the threads idle longest are the
    /// ones that reach this keep-alive and exit.
    pub const fn with_blocking_keep_alive(mut self, keep_alive: NonZeroDuration) -> Self {
        self.blocking_keep_alive = keep_alive;
        self
    }

    /// Set the maximum number of threads for synchronous filesystem calls.
    /// Defaults to 32. Storage starts one thread and grows the pool on demand.
    ///
    /// Directory operations on different partitions can occupy every thread.
    /// A removal can return while its thread is still closing the file.
    /// Even sequential removals can keep every thread busy closing files,
    /// delaying other filesystem calls until a thread is free.
    ///
    /// Each running removal batch can hold up to 16 unlinked files and
    /// one directory open. Allow for these descriptors when sizing the pool.
    ///
    /// These threads have no rings and do not count toward
    /// [`Self::with_max_blocking_threads`].
    pub const fn with_max_storage_threads(mut self, threads: NonZeroU32) -> Self {
        self.max_storage_threads = threads;
        self
    }

    /// Set how long surplus storage threads wait idle before exiting.
    /// Defaults to 10 seconds. Storage keeps one thread for final closes.
    pub const fn with_storage_keep_alive(mut self, keep_alive: NonZeroDuration) -> Self {
        self.storage_keep_alive = keep_alive;
        self
    }

    /// Set how often a busy pool worker looks at the global queue first: at
    /// least once every `interval` polls. Defaults to 31.
    ///
    /// A worker whose polls are long looks sooner, aiming for a look every 200
    /// us of polling but never more often than every other poll, so polls over
    /// 100 us leave the looks further apart. It times its polls at least once
    /// every 16 of them, so the pace soon follows a change in their length. An
    /// interval of 1 or 2 is not paced, so the looks come exactly that often.
    ///
    /// A smaller interval starts tasks in the global queue sooner at the cost
    /// of more synchronization. At 1, a busy worker checks the global queue
    /// before every poll and polls its own queued tasks only while the global
    /// queue is empty.
    pub const fn with_global_queue_interval(mut self, interval: NonZeroU32) -> Self {
        self.global_queue_interval = interval;
        self
    }

    /// Set the SQ size of each worker's io_uring ring, rounded up to a power of
    /// two. Defaults to 1024.
    ///
    /// Must round to at most 32,768. This bounds the requests one submission
    /// passes to the kernel, not the requests in flight. Network requests in
    /// flight are unbounded, like the tasks that await them, and storage
    /// requests follow [`Self::with_storage_queue_depth`].
    /// The CQ has twice as many entries as the SQ. Completions beyond its
    /// capacity wait in a kernel overflow list, whose entries are small
    /// kernel allocations charged to the memory cgroup. If an allocation
    /// fails, the kernel drops the completion and the worker fails. Cleanup
    /// cannot then retire the requests still in flight, so the process
    /// aborts rather than free memory the kernel may still write.
    pub const fn with_ring_size(mut self, size: NonZeroU32) -> Self {
        self.ring_size = size;
        self
    }

    /// Set how many storage operations (reads, writes, syncs, and resizes)
    /// each worker keeps in flight. Defaults to 1024.
    ///
    /// Further storage operations wait in their worker, in order, until one in
    /// flight completes, while network operations keep reaching the kernel. Set
    /// this near the storage device's queue depth. Requests beyond the depth a
    /// device accepts make the kernel retry them on its own worker threads at
    /// extra CPU cost, and many devices reach full throughput at a lower depth.
    /// Each worker with a ring applies the limit on its own, so busy workers
    /// together can keep more operations in flight. Blocking tasks share the
    /// limit of the blocking I/O worker.
    pub const fn with_storage_queue_depth(mut self, depth: NonZeroU32) -> Self {
        self.storage_queue_depth = depth;
        self
    }

    /// Set idle spinning policy. Use [`SpinnerConfig::disabled`] to disable it.
    pub const fn with_idle_spinner(mut self, config: SpinnerConfig) -> Self {
        self.idle_spinner = config;
        self
    }

    /// Set the stack size of pool, dedicated, blocking, blocking I/O, and Rayon
    /// threads. Worker zero runs on the calling thread and keeps its stack.
    pub const fn with_thread_stack_size(mut self, size: usize) -> Self {
        self.thread_stack_size = size;
        self
    }

    /// Set a hook that runs once on each thread the runtime creates, before the
    /// thread does any work.
    ///
    /// It runs on pool, dedicated, blocking, blocking I/O, storage, and Rayon
    /// threads. Worker zero runs on the thread calling
    /// [`crate::Runner::start`], which already exists and does not run it.
    ///
    /// Threads can run the hook concurrently. It must return promptly and must
    /// not panic. A panic aborts the process.
    pub fn with_thread_start_hook(
        mut self,
        hook: impl Fn() + Send + Sync + RefUnwindSafe + 'static,
    ) -> Self {
        self.thread_start_hook = ThreadStartHook::new(hook);
        self
    }

    /// Set whether spawned-task panics and the failures of dedicated and
    /// blocking workers are caught.
    ///
    /// Caught failures are logged without interrupting the root. Propagated
    /// failures are observed only while the root is executing. A failure of a
    /// pool worker or of the blocking I/O worker itself, such as an io_uring
    /// error, fails the runner with either setting. It interrupts the root
    /// while the root runs, and otherwise the runner resumes it after shutdown.
    /// Such failures include a panic in a waker or buffer destructor that a
    /// blocking task's I/O runs on the blocking I/O worker.
    ///
    /// A worker that fails to start, for example because its io_uring ring
    /// cannot be created, reports the error through the panic hook. With
    /// `panic = "abort"`, such a failure aborts the process with either
    /// setting, like a failure to spawn the worker's thread. Otherwise, a pool
    /// worker or the blocking I/O worker that fails to start fails the runner,
    /// and a dedicated worker that fails to start is reported like a task panic
    /// and closes the task's handle.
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
    /// Must be no greater than 30 years. Expiry requires the owning worker to
    /// serve the connection attempt.
    pub const fn with_connect_timeout(mut self, timeout: NonZeroDuration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the send and receive timeout, including queueing and partial progress.
    ///
    /// Must be no greater than 30 years. Expiry requires the owning worker to
    /// serve the operation.
    pub const fn with_read_write_timeout(mut self, timeout: NonZeroDuration) -> Self {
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
    pub const fn worker_threads(&self) -> NonZeroUsize {
        self.worker_threads
    }

    /// Return the maximum number of threads that run blocking tasks at once.
    pub const fn max_blocking_threads(&self) -> NonZeroU32 {
        self.max_blocking_threads
    }

    /// Return how many blocking threads the runner keeps while they are idle.
    pub const fn min_blocking_threads(&self) -> u32 {
        self.min_blocking_threads
    }

    /// Return how long a blocking thread beyond the minimum waits idle for
    /// another task before it exits.
    pub const fn blocking_keep_alive(&self) -> NonZeroDuration {
        self.blocking_keep_alive
    }

    /// Return the maximum number of storage threads.
    pub const fn max_storage_threads(&self) -> NonZeroU32 {
        self.max_storage_threads
    }

    /// Return how long surplus storage threads wait idle before exiting.
    pub const fn storage_keep_alive(&self) -> NonZeroDuration {
        self.storage_keep_alive
    }

    /// Return how often a busy pool worker looks at the global queue first:
    /// at least once every N polls.
    pub const fn global_queue_interval(&self) -> NonZeroU32 {
        self.global_queue_interval
    }

    /// Return the SQ size of each worker's io_uring ring.
    pub const fn ring_size(&self) -> NonZeroU32 {
        self.ring_size
    }

    /// Return how many storage operations each worker keeps in flight.
    pub const fn storage_queue_depth(&self) -> NonZeroU32 {
        self.storage_queue_depth
    }

    /// Return per-worker idle spinning configuration.
    pub const fn idle_spinner(&self) -> &SpinnerConfig {
        &self.idle_spinner
    }

    /// Return the configured pool, dedicated, blocking, blocking I/O, and Rayon
    /// thread stack size.
    pub const fn thread_stack_size(&self) -> usize {
        self.thread_stack_size
    }

    /// Return whether spawned-task panics and the failures of dedicated and
    /// blocking workers are caught.
    pub const fn catch_panics(&self) -> bool {
        self.catch_panics
    }

    /// Return the whole-call outbound connection timeout.
    pub const fn connect_timeout(&self) -> NonZeroDuration {
        self.connect_timeout
    }

    /// Return the whole-call send and receive timeout.
    pub const fn read_write_timeout(&self) -> NonZeroDuration {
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
            self.worker_threads.get() <= MAX_WORKERS,
            "worker threads ({}) must be at most {MAX_WORKERS}",
            self.worker_threads,
        );
        assert!(
            self.min_blocking_threads <= self.max_blocking_threads.get(),
            "min blocking threads ({}) must not exceed max blocking threads ({})",
            self.min_blocking_threads,
            self.max_blocking_threads,
        );
        self.ring_size = self
            .ring_size
            .checked_next_power_of_two()
            .expect("ring size overflow");
        assert!(self.ring_size.get() <= 32_768, "ring size exceeds 32768");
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
            self.connect_timeout.max(self.read_write_timeout).get() <= MAX_TIMEOUT,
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

/// Runner-wide services shared by every worker.
pub struct Shared {
    /// Placement shared by the runner's compute pools.
    rayon: RayonPools,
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
    /// Registration and cleanup barrier for dedicated tasks.
    dedicated: Arc<dedicated::Gate>,
    /// Registration, dispatch, and cleanup barrier for blocking tasks and
    /// their threads.
    blocking: Arc<blocking::Pool>,
    /// Mailbox of the blocking I/O worker, which the proxy of every blocking
    /// task hands its I/O to. Created before any worker starts, like the pool
    /// workers' mailboxes.
    blocking_io: Arc<Mailbox>,
    /// Every live ordinary task, retained so the pool workers' cleanup can
    /// drop its future.
    tasks: Tasks,
    /// Metered storage with its filesystem pool and directory hold.
    storage: MeteredStorage<Storage>,
    /// Metered native socket adapter.
    network: MeteredNetwork<Network>,
    /// Idle spin policy, calibrated once at startup. It never spins itself, so
    /// each worker, solo ones included, drives with a clone that starts from
    /// the initial budget.
    spinner: Spinner,
}

/// A reserved dedicated or blocking task, with the runtime services and
/// reservation that go with it to the thread that runs it.
///
/// Field order destroys a refused task, or one whose thread cannot be created,
/// and Shared before the reservation is released.
struct Launch<R> {
    /// Task to execute, or destroy if refused or thread creation fails.
    task: BoxedTask,
    /// Runtime services retained until execution and cleanup finish.
    shared: Arc<Shared>,
    /// Reservation released after the preceding owners are destroyed.
    reservation: R,
}

impl<R> Launch<R> {
    /// Execute a reserved dedicated or blocking task on this thread through
    /// `run`, which runs the task as the root of a worker and cleans the
    /// worker up, and report a failure. Returns what `run` returns, or `None`
    /// after a failure. A worker that `run` returns keeps its own reference
    /// to [`Shared`].
    fn run<T>(self, run: impl FnOnce(&Arc<Shared>, TaskRoot) -> Result<T, Panic>) -> Option<T> {
        // Bind the reservation first so unwinding releases it last.
        let Self {
            reservation,
            shared,
            task,
        } = self;

        // Startup may reject the builder without invoking it. Its captured
        // root keeps the same disposal boundary as an executing spawned task.
        let result = catch_unwind(AssertUnwindSafe(|| {
            run(&shared, TaskRoot { task: Some(task) })
        }));

        // A startup failure, a retained worker failure, and an escaped panic
        // are all reported like a task panic, so the catch_panics setting
        // decides whether they interrupt the runner's root.
        let output = match result {
            Ok(Ok(output)) => Some(output),
            Ok(Err(panic)) | Err(panic) => {
                shared.panicker.notify(panic);
                None
            }
        };

        // Runtime cleanup, Shared destruction, and failure publication precede
        // counter release. Native TLS destruction remains outside this boundary.
        drop(shared);
        drop(reservation);
        output
    }
}

/// Reservation held across a task factory for the placement a spawn chose.
enum Reserved {
    /// Ordinary task, registered in the task set once its factory returns.
    Ordinary,
    /// Dedicated task, holding a dedicated gate reservation.
    Dedicated(dedicated::Reservation),
    /// Blocking task, holding a blocking pool reservation.
    Blocking(blocking::Reservation),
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
///
/// A blocking task's ring-backed I/O is performed by the runner's blocking I/O
/// worker on another thread, so each operation is slower than in an ordinary or
/// dedicated task (see [`Config`]).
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

        // Dedicated and blocking spawns reserve their task before the factory
        // runs, so shutdown waits for them. Ordinary spawns only check that the
        // task set still accepts tasks.
        let reserved = match execution {
            Execution::Dedicated => {
                let Some(reservation) = shared.dedicated.reserve() else {
                    return Handle::closed(metric);
                };
                Reserved::Dedicated(reservation)
            }
            Execution::Shared(true) => {
                let Some(reservation) = shared.blocking.reserve() else {
                    return Handle::closed(metric);
                };
                Reserved::Blocking(reservation)
            }
            Execution::Shared(false) => {
                if shared.tasks.is_closed() {
                    return Handle::closed(metric);
                }
                Reserved::Ordinary
            }
        };

        // User construction runs on the caller with no runtime borrow or lock.
        // A reserved task remains counted through construction and launch or
        // disposal after closure, including when the factory unwinds.
        let guard = FactoryGuard::new(&parent, metric);
        let future = f(self);

        // The execution wrapper takes over cleanup once the factory returns.
        // The user's future is wrapped inside it, so the wakes that its
        // destruction makes and the one its result sends to a joiner come after
        // the future has recorded its end.
        let (future, handle) = Handle::init(
            Finishing::new(future),
            guard.disarm(),
            shared.panicker.clone(),
            parent.clone(),
        );

        // A dedicated or blocking worker polls the future as its root. An
        // ordinary spawn becomes a task of the pool.
        match reserved {
            Reserved::Dedicated(reservation) => {
                let launch = Launch {
                    task: Box::pin(future),
                    shared,
                    reservation,
                };
                if let Err(launch) = dedicated::launch(launch) {
                    // A refusal after closure follows the caller's panic
                    // boundary. The unpolled task cancels descendants and
                    // finishes metrics before it destroys its captures.
                    drop(launch);
                }
            }
            Reserved::Blocking(reservation) => {
                // Keep a handle to the blocking pool, since `shared` moves into
                // the launch that the pool receives.
                let blocking = shared.blocking.clone();
                let launch = Launch {
                    task: Box::pin(future),
                    shared,
                    reservation,
                };
                if let Err(launch) = blocking.submit(launch) {
                    // A refusal after closure follows the caller's panic
                    // boundary. The unpolled task cancels descendants and
                    // finishes metrics before it destroys its captures.
                    drop(launch);
                }
            }
            Reserved::Ordinary => {
                if let Err(task) =
                    Task::register(future, &shared.tasks, Arc::downgrade(&shared.pool))
                {
                    // A refusal after closure follows the caller's panic
                    // boundary. The unpolled task cancels descendants and
                    // finishes metrics before it destroys its captures.
                    task.clear();
                }
            }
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
        let hook = self.shared.cfg.thread_start_hook.clone();
        self.shared
            .rayon
            .build(
                ThreadPoolBuilder::new(parallelism)
                    .thread_name(|position| format!("iou-rayon-{}", position.index))
                    .stack_size(self.shared.cfg.thread_stack_size)
                    .start_handler(move |_| hook.run()),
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
        let storage = &self.shared.storage;
        let (removal, wait) = storage.inner().dispatch_removals(removals, after);

        // Only a pending `after` needs a task. Register it with the runner
        // so dropping the caller or its ticket cannot cancel the batch.
        if let Some(wait) = wait
            && let Err(task) =
                Task::register(wait, &self.shared.tasks, Arc::downgrade(&self.shared.pool))
        {
            // Shutdown closed the task set before it took ownership. Drop the
            // wait here to release its reservations and report Error::Closed.
            task.clear();
        }

        storage.submitted(removal)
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
    /// Local state retained until its driver has drained and been destroyed,
    /// then replaced if [`Self::renew`] prepares the worker for another root.
    local: Rc<RefCell<Local>>,
    /// Installed when a root starts, and cleared only after local cleanup,
    /// including during an unexpected unwind.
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
    /// aims to last [`pool::BACKLOG_SLICE`], so the remaining due timers get
    /// their next budgeted pass without waiting for a full batch. It runs
    /// longer while the run queue is full, and [`BATCH_SIZE`] polls end it
    /// regardless (see [`Worker::poll_pool`]). A pool worker limits its own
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
}

impl Worker {
    /// Construct the cleanup owner of `local`, which the worker installs in TLS
    /// only once it starts a root. A pool worker counts itself in the pool's
    /// shutdown barrier, and its cleanup leaves it. The worker keeps `parker`,
    /// the parker of the word its `local` driver and mailbox notify, and
    /// `shared`, the runner's state.
    fn new(shared: Arc<Shared>, local: Local, parker: Parker) -> Self {
        if local.role().is_pool() {
            shared.pool.enter();
        }
        Self {
            local: Rc::new(RefCell::new(local)),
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
        }
    }

    /// Create a worker and drive a stack-pinned root, retaining the worker for cleanup.
    ///
    /// The worker waits through `parker`, the only handle that can wait on its
    /// word. A pool worker must receive the parker [`Pool::new`] created for
    /// its index, and a solo worker can take a fresh one. A solo worker uses
    /// `mailbox`, which must notify `parker`, or creates one. Only the
    /// blocking I/O worker passes a mailbox.
    ///
    /// The optional service task runs alongside the root. Only worker zero,
    /// which owns the runner, closes the dedicated gate, the blocking pool, the
    /// task set and the global queue when its root exits.
    ///
    /// Root construction, execution, and destruction share a panic boundary.
    /// A startup error goes through the panic hook once and returns as that
    /// panic's payload. Later failures are retained in the worker so the caller
    /// can cancel accepted tasks and clean up with TLS still installed.
    pub fn run<F, Fut>(
        shared: Arc<Shared>,
        role: Role,
        parker: Parker,
        mailbox: Option<Arc<Mailbox>>,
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
                let fault = tests::before_startup(&shared);
            } else {
                let fault: std::io::Result<()> = Ok(());
            }
        }

        let seat = match role {
            Role::Pool(index) => Some((index, shared.pool.clone(), shared.tasks.id())),
            Role::Solo => None,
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
                    shared.cfg.storage_queue_depth,
                    seat,
                    mailbox,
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

    /// Install this worker in TLS and drive a stack-pinned root, built by
    /// `build`, beside the optional service task, then close registration (see
    /// [`Self::run`]). Returns the root output, or `None` with the failure
    /// retained in the worker. Panics if this thread already has a worker
    /// installed.
    fn run_root<F, Fut>(&mut self, build: F, service: Option<BoxedTask>) -> Option<Fut::Output>
    where
        F: FnOnce() -> Fut,
        Fut: Future,
    {
        // TLS is installed per root rather than at construction, since a
        // blocking worker runs one root after another, and its cleanup clears
        // TLS before the worker is renewed with a new Local for the next.
        self.scope = Some(Scope::install(self.local.clone()));
        let shared = self.shared.clone();
        let (mailbox, role) = {
            let local = self.local.borrow();
            (local.mailbox().clone(), local.role())
        };

        // Register the background service as an ordinary task before constructing
        // the separately polled root. Only worker zero closes the task set, after
        // its root exits, so the set is still open.
        if let Some(service) = service {
            Task::register(service, &shared.tasks, Arc::downgrade(&shared.pool))
                .ok()
                .expect("task set must be open before root construction");
        }

        let root_waker = RootWaker::new(Arc::downgrade(&mailbox)).into();

        // The catch owns the root, including when interrupted. Worker and TLS stay
        // outside it so root destruction can orphan operations or spawn more work.
        let result = catch_unwind(AssertUnwindSafe(|| {
            let root = pin!(build());

            // A pool worker's pick cadence, for the whole drive loop.
            let mut shift = role
                .is_pool()
                .then(|| Shift::new(&shared.pool, shared.cfg.global_queue_interval.get()));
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
        // Close the dedicated gate and the blocking pool before the task set
        // and the global queue, so a dedicated or blocking spawn whose factory
        // returns later is refused.
        if role.owns_runner() {
            shared.dedicated.close();
            shared.blocking.close();
        }

        self.begin_close();
        output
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
    /// pool's global queue. A solo worker closes its mailbox, retaining queued
    /// messages, while a pool worker keeps its mailbox open until every pool
    /// worker has finished its last poll, and [`Self::cleanup`] then closes it.
    /// Repeated calls leave the worker closed and preserve its existing inbox.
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

                #[cfg(test)]
                tests::after_task_set_close(&self.shared);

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
        // Keep queued messages until cleanup can close or dispose of them
        // outside the local borrow. The inbox pops in send order, so the closed
        // mailbox's messages, sent after any the worker already took, go
        // beneath those.
        let mut messages = mailbox.close();
        if messages.is_empty() {
            return;
        }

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
        // A blocking worker has no driver, so no kernel resources.
        let retirement = self.local.borrow().has_driver().then(|| RetirementGuard);
        self.begin_close();

        // A pool worker drains the task set and passes the pool's shutdown
        // barrier before it closes its mailbox, whose queued messages then join
        // the inbox drained below.
        let role = self.local.borrow().role();
        if let Role::Pool(index) = role {
            self.cleanup_pool(index);
        }

        // Closing the driver below subsumes queued I/O cancellations. Discard
        // queued forwarding messages so their receivers observe closure, and
        // close queued proxy messages in send order. Senders and discarded
        // requests or observers can run callbacks on drop, so destroy them
        // outside the local borrow, and retain a panic like any deferred
        // callback's. Destroy a discarded request and its observer separately,
        // so a panic in one does not destroy the other during its unwind.
        while let Some(message) = self.inbox.pop() {
            match message {
                Message::Proxy(message) => {
                    let discarded = {
                        let mut local = self.local.borrow_mut();
                        let (driver, now, deferred) = local.engine();
                        message.close(driver, now, deferred)
                    };

                    if let Some((request, observer)) = discarded {
                        self.panics.run(|| drop(request));
                        self.panics.run(|| drop(observer));
                    }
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

    /// Run a kernel service pass without deferring it, then detach and run one
    /// callback batch. Return the searcher's held count first if a searcher is
    /// supplied and the batch is nonempty.
    #[inline]
    fn catch_up(&mut self, searcher: Option<&mut Searcher<'_>>) {
        self.service(false);
        self.callbacks(searcher);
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
            Role::Solo => (None, None),
        };
        let owner = shared.tasks.id();

        // A pool worker's part in searching and waking. Dropped on every
        // return and unwind of this loop, it withdraws a live idle publication
        // and returns a held search count before the caller destroys the root.
        let mut searcher = index.map(|index| shared.pool.searcher(index));

        // The runner calibrated its spinner at startup, so a clone spins at
        // once.
        let mut spinner = shared.spinner.clone();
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

            // Pool workers poll a bounded batch of ordinary tasks. A solo
            // worker polls only its root.
            if let (Some(pool), Some(searcher), Some(shift)) = (pool, &mut searcher, &mut shift) {
                self.poll_pool(pool, searcher, shift, owner);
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
                // poll's record classifies the root's spawns and its wakes of
                // tasks for placement, as a task's does.
                if let Poll::Ready(output) = with_root_poll(|| root.as_mut().poll(&mut cx)) {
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

            // Take a fresh time sample at this actual idle boundary, after any
            // elapsed callback time. Busy turns do not reach this clock read.
            // Waiting for an expired deadline would not block, so this ends a
            // search as well, and the catch-up's callbacks run user code.
            let deadline = self.local.borrow_mut().park_deadline();
            let mut now = Instant::now();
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
            if let Some(searcher) = &mut searcher {
                match self.search_before_park(searcher) {
                    Park::Run => {
                        // Running again ends a search, and the catch-up's
                        // callbacks run user code.
                        searcher.leave_search();

                        if owed {
                            self.catch_up(None);
                        }

                        continue;
                    }

                    // Serve this worker's own work before the next search,
                    // keeping the count unless a callback runs.
                    Park::Search => {
                        if owed {
                            self.catch_up(Some(searcher));
                        }

                        continue;
                    }

                    // The search can outlast a few graces, so time the spin
                    // and the wait from its end.
                    Park::Wait => now = Instant::now(),
                }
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
                // round again without searching, or at its next park. A worker
                // claimed from a long wait looks before it hands its duty on,
                // so the wait is recorded before callbacks can return that
                // count.
                if let Some(searcher) = &mut searcher {
                    searcher.finish_park();
                    searcher.waited(now.elapsed());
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
                if (near_deadline || !spinner.spin(|| self.parker.moved(seen)))
                    && let Some(duration) = self.parker.park(seen, deadline)
                {
                    spinner.on_wake(duration);
                }

                // End this publication even when spinning or a notification
                // avoided blocking, and record the wait as above. The next park
                // needs a fresh publication.
                if let Some(searcher) = &mut searcher {
                    searcher.finish_park();
                    searcher.waited(now.elapsed());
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

/// A worker on a thread of its own from startup until shutdown. Its root ends
/// once its stop flag is set, and the stop wakes that root through the worker's
/// mailbox.
enum Resident {
    /// Pool worker at this index after worker zero, on `iou-pool-{index}`. Its
    /// root ends once worker zero stops the pool.
    Pool(u32),
    /// The blocking I/O worker, on `iou-block-io`, with the flag that stopping
    /// its [`blocking::IoWorker`] sets.
    BlockingIo(Arc<AtomicBool>),
}

impl Resident {
    /// Start the worker on its own thread and wait until its ring and TLS
    /// exist. Join a worker that failed to start before resuming its panic.
    fn start(self, shared: &Arc<Shared>, failures: &Panicker, parker: Parker) -> JoinHandle<()> {
        let name = match &self {
            Self::Pool(index) => format!("iou-pool-{index}"),
            Self::BlockingIo(_) => "iou-block-io".into(),
        };

        let (ready, started) = mpsc::channel();
        let shared = shared.clone();
        let failures = failures.clone();
        let handle = thread::Builder::new()
            .name(name)
            .stack_size(shared.cfg.thread_stack_size())
            .spawn(move || self.run(shared, failures, parker, ready))
            .expect("resident worker thread must spawn");

        // A worker that failed to start returns no handle to keep, so join its
        // thread here rather than leave it detached, then resume its panic in
        // the starter.
        match started.recv() {
            Ok(Ok(())) => handle,
            result => {
                handle
                    .join()
                    .expect("resident worker catches startup failures");

                let panic = result
                    .expect("resident worker must report its startup before exiting")
                    .unwrap_err();
                resume_unwind(panic)
            }
        }
    }

    /// Run the worker on this thread and report its startup to the caller. A
    /// failure before startup completes goes to the caller. A later drive
    /// failure goes to the runner before cleanup, which may wait for worker
    /// zero to close the pool, and a failure during cleanup also reaches the
    /// runner.
    fn run(
        self,
        shared: Arc<Shared>,
        failures: Panicker,
        parker: Parker,
        ready: mpsc::Sender<Result<(), Panic>>,
    ) {
        // Run the hook before the worker starts and reports that it is ready.
        shared.cfg.thread_start_hook.run();

        // Keep the pool so a failure during cleanup can still wake worker zero.
        let pool = shared.pool.clone();
        let (role, mailbox) = match &self {
            Self::Pool(index) => (Role::Pool(*index), None),
            Self::BlockingIo(_) => (Role::Solo, Some(shared.blocking_io.clone())),
        };

        // Readiness is sent only once the worker exists with its io_uring ring
        // and TLS, which is when its root is built. The sender is kept until
        // then, so a startup failure can be returned to the starter instead.
        let mut ready = Some(ready);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let (mut worker, _) = Worker::run(
                shared,
                role,
                parker,
                mailbox,
                || {
                    let _ = ready.take().unwrap().send(Ok(()));

                    // The root only waits for its stop flag. Each stop sets the
                    // flag before it sends this worker's mailbox a root wake,
                    // so the poll after that wake sees the flag.
                    poll_fn(|_| match &self {
                        Self::Pool(_) if pool.is_stopped() => Poll::Ready(()),
                        Self::BlockingIo(stop) if stop.load(Ordering::Acquire) => Poll::Ready(()),
                        _ => Poll::Pending,
                    })
                },
                None,
            )?;

            // Report a failure that ended the drive loop before cleanup, since
            // a pool worker's cleanup waits for the pool to close, which
            // happens only once worker zero's root ends.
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
            // A worker that never started must keep worker zero's root from
            // being built, so its failure goes to the starter, which resumes
            // it. If the starter is gone, the unsent payload may panic on drop.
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
}

/// Send `panic`, a failure of a worker the runner cannot run without, to
/// `failures`, the runner's worker failure channel, and wake worker zero's
/// root, which takes the failure before its next poll. Only the first failure
/// is delivered, and destroying a later one cannot unwind out of the worker's
/// thread.
fn fail_runner(failures: &Panicker, pool: &Pool, panic: Panic) {
    Panics::contain(|| failures.notify(panic));

    // Worker zero closes its mailbox only in its cleanup, after its root has
    // ended, and the runner then takes the failure from the channel once it has
    // joined this worker, so a failed send loses nothing.
    let _ = pool.mailbox(0).send(Message::WakeRoot);
}

/// Native io_uring runner executing ordinary tasks on a pool of workers, the
/// first on its calling thread.
///
/// Starting the runner inside another executor's task is unsupported. Use a
/// separate thread so the executor can keep making progress. For example, a
/// Tokio task that exhausts its cooperative budget must yield to replenish it,
/// but [`crate::Runner::start`] holds the calling thread until the runner exits.
///
/// The root future doesn't have to be Send and always runs on the calling
/// thread. Ordinary spawned futures run on whichever pool worker takes them,
/// dedicated ones on threads of their own, and blocking ones on blocking
/// threads. The runner waits for every pool worker, the cleanup of dedicated
/// and blocking tasks, every blocking thread, the blocking I/O worker, and
/// retained writes, syncs, and resizes. It then drains admitted storage work
/// before returning or resuming a panic. Blobs held beyond shutdown keep a
/// storage thread for their final close. Native thread-local destruction may follow.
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
            max_threads: self.cfg.max_storage_threads,
            keep_alive: self.cfg.storage_keep_alive,
            thread_start_hook: self.cfg.thread_start_hook.clone(),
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
                connect_timeout: self.cfg.connect_timeout.get(),
                read_write_timeout: self.cfg.read_write_timeout.get(),
                read_buffer_size: self.cfg.read_buffer_size,
            }),
            &mut runtime_registry,
        );
        let (panicker, tasks) = Panicker::new(self.cfg.catch_panics);

        // A pool worker or the blocking I/O worker that fails interrupts the
        // root even when task panics are caught, since the runner cannot run
        // without it. The worker wakes the root, which takes the failure before
        // each poll. The receiver outlives the root, so a failure after the
        // root completes still fails the runner.
        let (failures, mut worker_failures) = Panicker::new(false);

        // Pool::new creates every pool worker's parker, its mailbox, and the
        // unparker the idle state wakes it through before any worker starts, so
        // a push can wake any of them from the first spawn on. Each worker
        // starts with the parker the pool created for it.
        let (pool, parkers) = Pool::new(self.cfg.worker_threads.get());
        let workers = pool.workers();
        let mut parkers = parkers.into_iter();
        let parker = parkers.next().expect("the pool must have worker zero");

        // The blocking I/O worker's parker and mailbox also exist before any
        // worker starts, so the proxy of every blocking task can hold the
        // mailbox from the first spawn on.
        let io_parker = Parker::new();
        let blocking_io = Arc::new(Mailbox::new(io_parker.unparker()));

        // With spinning enabled, calibrate once, with the spin's own
        // condition: a spin ends once a notification moves the worker's word.
        // Every worker drives with a clone.
        let spinner = {
            let seen = parker.observe();
            Spinner::new(&self.cfg.idle_spinner, || parker.moved(seen))
        };

        let shared = Arc::new(Shared {
            rayon: RayonPools::default(),
            cfg: self.cfg,
            pool: Arc::new(pool),
            registry,
            metrics,
            pending_operations,
            shutdown: Mutex::new(Stopper::default()),
            panicker,
            dedicated: Arc::new(dedicated::Gate::default()),
            blocking: Arc::new(blocking::Pool::default()),
            blocking_io,
            tasks: Tasks::new(workers),
            storage,
            network,
            spinner,
        });

        let label = Label::root();
        shared.metrics.tasks_spawned.get_or_create(&label).inc();

        let metric = MetricHandle::new(shared.metrics.tasks_running.get_or_create(&label).clone());
        let tree = Tree::root();
        let context_shared = shared.clone();
        let context_tree = tree.clone();

        // Both are filled by worker zero's root builder. The blocking I/O
        // worker stays unset if startup fails before it starts.
        let mut threads = pool::Threads::default();
        let mut io = None;

        // The root factory needs TLS installed so it can synchronously spawn or
        // register work, and it runs only once every pool worker, the blocking
        // I/O worker, and the minimum blocking threads have started. Task
        // panics interrupt the root inside the worker failure check, so they
        // are observed only until the root completes, before its state is
        // destroyed.
        let output = Worker::run(
            shared.clone(),
            Role::Pool(0),
            parker,
            None,
            || {
                // A startup failure destroys the unbuilt root outside the
                // unwind, since its destructor may panic, and then resumes.
                if let Err(panic) = catch_unwind(AssertUnwindSafe(|| {
                    for (index, parker) in (1..).zip(parkers) {
                        threads.start(&shared, &failures, index, parker);
                    }

                    io = Some(blocking::IoWorker::start(&shared, &failures, io_parker));
                    shared.blocking.start_minimum(&shared);
                })) {
                    Panics::contain(|| drop(f));
                    resume_unwind(panic);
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

            // Dedicated and blocking task cleanup may depend on resources
            // released by pool task disposal or I/O retirement, so drain the
            // pool first. Wait for both dedicated tasks and blocking tasks and
            // threads before stopping the blocking I/O worker.
            shared.dedicated.wait();
            shared.blocking.wait();

            // No blocking thread remains to hand the blocking I/O worker a
            // request. It finishes those it holds, reports any failure, and
            // exits.
            if let Some(io) = io.take() {
                worker.panics.run(|| io.stop());
            }

            // Every pool worker and the blocking I/O worker have been joined,
            // so a failure any of them sent after the root ended is in the
            // channel now.
            if let Some(panic) = worker_failures.try_take() {
                worker.panics.retain(panic);
            }
            worker.result(output)
        });

        // The last ring retirement may have released a file. Drain all
        // admitted storage work even if a context escapes the runner.
        shared.storage.inner().shutdown();
        metric.finish();

        match output {
            Ok(output) => output,
            Err(panic) => resume_unwind(panic),
        }
    }
}

mod blocking;
mod dedicated;
pub(super) mod pool;

#[cfg(test)]
pub mod tests;
