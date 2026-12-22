//! A deterministic runtime that randomly selects tasks to run based on a seed
//!
//! # Panics
//!
//! Unless configured otherwise, any task panic will lead to a runtime panic.
//!
//! # Hosts
//!
//! [Runner::orchestrate] runs a controller without an address. Create each participant
//! with [World::host] and give the application its [Host::context]. A crash revokes that
//! incarnation's handles. [Host::restart] returns a fresh context with its durable state.
//!
//! ```text
//!    World (shared clock, RNG, network)
//!      |
//!      +-- Host 127.0.0.1 --- Context -> application tasks
//!      +-- Host 10.0.0.1 ---- Context -> application tasks
//! ```
//!
//! For a single application, [crate::Runner::start] supplies a [Context] directly.
//!
//! # Storage
//!
//! Each blob is held in one contiguous in-memory allocation. A write or resize that would
//! require a length beyond the addressable allocation size returns [crate::Error::OffsetOverflow],
//! even when its physical extent is otherwise valid.
//!
//! Storage models the [Blob](crate::Blob) contract as the io_uring and Tokio backends exercise
//! it rather than any one outcome. By default, mutations pending at the same time take effect in
//! an order chosen from the seed, and a mutation whose future was dropped can still take effect
//! after later operations complete (see [FaultConfig::reorder_rate]). A read that overlaps a
//! pending mutation sees it monotonically, either before or after it takes effect. When a blob
//! opens again after every handle of its previous open was dropped, that open's unsynced
//! mutations either become durable, as the io_uring and Tokio backends make them, or are
//! discarded, as the contract allows (see [FaultConfig::reopen_flush_rate]). Tests that must pin
//! a single outcome can opt out with [FaultConfig::in_call_order].
//!
//! # External Processes
//!
//! When testing an application that interacts with some external process, it can appear to
//! the runtime that progress has stalled because no pending tasks can make progress and/or
//! that futures resolve at variable latency (which in turn triggers non-deterministic execution).
//!
//! To support such applications, the runtime can be built with the `external` feature to both
//! sleep for each [Config::cycle] (opting to wait if all futures are pending) and to constrain
//! the resolution latency of any future (with `pace()`).
//!
//! **Applications that do not interact with external processes (or are able to mock them) should never
//! need to enable this feature. It is commonly used when testing consensus with external execution environments
//! that use their own runtime (but are deterministic over some set of inputs).**
//!
//! # Metrics
//!
//! This runtime enforces metrics are unique and well-formed:
//! - Labels must start with `[a-zA-Z]` and contain only `[a-zA-Z0-9_]`
//! - Re-registering the same metric key reuses the existing metric handle when the type matches
//!
//! # Example
//!
//! ```rust
//! use commonware_runtime::{Spawner, Runner, deterministic, Metrics, Supervisor};
//!
//! let executor =  deterministic::Runner::default();
//! executor.start(|context| async move {
//!     println!("Parent started");
//!     let result = context.child("child").spawn(|_| async move {
//!         println!("Child started");
//!         "hello"
//!     });
//!     println!("Child result: {:?}", result.await);
//!     println!("Parent exited");
//!     println!("Auditor state: {}", context.auditor().state());
//! });
//! ```

pub mod storage;

/// Controls and statistics for sockets in a multi-host simulation.
///
/// A worker that makes a socket ready queues a directly waiting task before the
/// clock can skip ahead. A combinator such as `FuturesUnordered` uses its own
/// waker. Once the worker claims that callback, simulated time can advance before
/// the callback runs. Synchronize with the worker if the order matters.
pub mod network {
    pub use crate::network::simulated::socket::{Behavior, Link, NetworkError, Oracle, Statistics};
}
pub use crate::storage::faulty::{
    Config as FaultConfig, PartialWriteMode, ResizeConfig, WriteConfig,
};
use crate::{
    BlobVersion, Clock, Error, Execution, Handle, IoBufs, ListenerOf, METRICS_PREFIX, Name,
    Panicked, child_label,
    network::{
        audited::Network as AuditedNetwork,
        metered::Network as MeteredNetwork,
        simulated::socket::{
            Config as SocketConfig, Fabric, Network as SimulatedNetwork, NetworkCheckpoint,
        },
    },
    prefixed_name,
    storage::{
        audited::{Blob as AuditedBlob, Storage as AuditedStorage},
        faulty::{Blob as FaultyBlob, CrashBuffers, FaultGate, Retired, Storage as FaultyStorage},
        memory::{
            Blob as MemBlob, Snapshot as MemStorageSnapshot, Storage as MemStorage,
            open::{Blob as OpenBlob, Opens},
        },
        metered::{Blob as MeteredBlob, Storage as MeteredStorage},
    },
    telemetry::metrics::{
        CounterFamily, GaugeFamily, Metric, Register, Registered, Registry, SharedMetric,
        add_attribute, raw, task::Label, validate_label,
    },
    utils::{
        FactoryGuard, Panicker,
        panics::Panics,
        signal::{Shutdown, Signal},
        supervision::Tree,
        wake_all,
    },
};
#[cfg(feature = "external")]
use crate::{Blocker, Pacer};
use commonware_codec::Encode;
use commonware_cryptography::Hasher;
use commonware_cryptography_crc::Crc32;
use commonware_formatting::hex;
use commonware_macros::select;
use commonware_parallel::{
    Rayon, ThreadPool,
    rayon::{ThreadPoolBuildError, ThreadPoolBuilder},
};
use commonware_utils::{
    Cached, NZDuration, NZUsize, NonZeroDuration, SystemTimeExt,
    sync::{Mutex, MutexGuard, RwLock},
};
#[cfg(feature = "external")]
use futures::task::noop_waker;
use futures::{
    Future,
    future::LocalBoxFuture,
    task::{ArcWake, AtomicWaker, waker},
};
#[cfg(feature = "external")]
use pin_project::pin_project;
use rand::{CryptoRng, Rng, SeedableRng, TryCryptoRng, TryRng, prelude::SliceRandom, rngs::StdRng};
use std::{
    collections::{BTreeMap, BinaryHeap, HashMap},
    convert::Infallible,
    mem::{replace, take},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    panic::resume_unwind,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{self, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::trace;

#[derive(Debug)]
struct Metrics {
    _iterations: Registered<SharedMetric<raw::Counter>>,
    tasks_spawned: CounterFamily<Label>,
    tasks_running: GaugeFamily<Label>,
    task_polls: CounterFamily<Label>,
}

impl Metrics {
    fn init(registry: &mut impl Register, iterations: Arc<raw::Counter>) -> Self {
        Self {
            // A registration with the same name must not get a writable copy of the
            // executor counter shared by every host and incarnation.
            _iterations: registry.register(
                "iterations",
                "Total number of iterations",
                SharedMetric(iterations),
            ),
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
            task_polls: registry.register(
                "task_polls",
                "Total number of task polls",
                raw::Family::default(),
            ),
        }
    }
}

/// A CRC32C digest.
type Digest = [u8; 4];

/// Hashes an unambiguous sequence of fields for deterministic runtime auditing.
#[derive(Default)]
pub(crate) struct AuditHasher(Crc32);

impl AuditHasher {
    /// Adds a length-prefixed field to the audit.
    pub(crate) fn update(&mut self, value: impl AsRef<[u8]>) {
        let value = value.as_ref();
        self.0.update(&(value.len() as u64).to_be_bytes());
        self.0.update(value);
    }

    /// Adds the logical contents of `bufs` as one length-prefixed field.
    ///
    /// Physical chunk boundaries are excluded because they are not part of the storage or network
    /// operation being audited.
    pub(crate) fn update_bufs(&mut self, bufs: &IoBufs) {
        self.0.update(&(bufs.len() as u64).to_be_bytes());
        bufs.for_each_chunk(|chunk| {
            self.0.update(chunk);
        });
    }

    /// Returns the digest of all fields added to the audit.
    pub(crate) fn finalize(self) -> Digest {
        self.0.finalize().1.0
    }
}

/// Track the state of the runtime for determinism auditing.
pub struct Auditor {
    digest: Arc<Mutex<Digest>>,
    /// Host events include their address. Shared and single-host events have no prefix.
    scope: Option<Box<[u8]>>,
}

impl Default for Auditor {
    fn default() -> Self {
        Self {
            digest: Arc::new(Mutex::new(Digest::default())),
            scope: None,
        }
    }
}

impl Auditor {
    /// Creates a child auditor sharing the same digest state but tagging every event with `scope`.
    pub(crate) fn scoped(&self, scope: impl AsRef<[u8]>) -> Arc<Self> {
        Arc::new(Self {
            digest: self.digest.clone(),
            scope: Some(scope.as_ref().to_vec().into_boxed_slice()),
        })
    }

    /// Creates an independent auditor initialized to the current digest so surviving handles
    /// from an ended run cannot mutate a checkpoint or recovered runner's audit history.
    pub(crate) fn detached_snapshot(&self) -> Arc<Self> {
        let current = *self.digest.lock();
        Arc::new(Self {
            digest: Arc::new(Mutex::new(current)),
            scope: None,
        })
    }

    /// Record that an event happened.
    /// This auditor's hash will be updated with the event's `label` and
    /// whatever other data is passed in the `payload` closure.
    pub(crate) fn event<F>(&self, label: &'static [u8], payload: F)
    where
        F: FnOnce(&mut AuditHasher),
    {
        let mut digest = self.digest.lock();

        let mut hasher = AuditHasher::default();
        hasher.update(digest.as_ref());
        if let Some(scope) = &self.scope {
            hasher.update(b"host_scope");
            hasher.update(scope);
        }
        hasher.update(label);
        payload(&mut hasher);

        *digest = hasher.finalize();
    }

    /// Generate a representation of the current state of the runtime.
    ///
    /// This can be used to ensure that logic running on top
    /// of the runtime is interacting deterministically.
    pub fn state(&self) -> String {
        let hash = self.digest.lock();
        hex(hash.as_ref())
    }
}

/// A dynamic RNG that can safely be sent between threads.
pub type BoxDynRng = Box<dyn CryptoRng + Send + 'static>;

/// Configuration for the `deterministic` runtime.
pub struct Config {
    /// Random number generator.
    rng: BoxDynRng,

    /// The cycle duration determines how much time is advanced after each iteration of the event
    /// loop. This is useful to prevent starvation if some task never yields.
    cycle: NonZeroDuration,

    /// Time the runtime starts at.
    start_time: SystemTime,

    /// If the runtime is still executing at this point (i.e. a test hasn't stopped), panic.
    timeout: Option<Duration>,

    /// Whether spawned tasks should catch panics instead of propagating them.
    catch_panics: bool,

    /// Configuration for deterministic storage fault injection and mutation ordering.
    /// Defaults to [FaultConfig::default] (no injected faults, reordering and reopen flushing on).
    storage_fault_cfg: FaultConfig,

    /// Buffer sizes shared by all simulated sockets in the run.
    socket: SocketConfig,

    /// Timeout for establishing deterministic network connections via `Network::dial`.
    ///
    /// Defaults to `Some(10 seconds)`, matching the `tokio` and `io_uring` runtimes.
    /// Pass `None` to disable connect timeouts.
    connect_timeout: Option<NonZeroDuration>,

    /// Timeout bounding full `Sink::send` and `Stream::recv` calls on the deterministic network.
    ///
    /// Defaults to `Some(60 seconds)`, matching the `tokio` and `io_uring` runtimes.
    /// Pass `None` to disable read/write timeouts.
    read_write_timeout: Option<NonZeroDuration>,
}

impl Config {
    /// Returns a new [Config] with default values.
    pub fn new() -> Self {
        Self {
            rng: Box::new(StdRng::seed_from_u64(42)),
            cycle: NZDuration!(Duration::from_millis(1)),
            start_time: UNIX_EPOCH,
            timeout: None,
            catch_panics: false,
            storage_fault_cfg: FaultConfig::default(),
            socket: SocketConfig::default(),
            connect_timeout: Some(NZDuration!(Duration::from_secs(10))),
            read_write_timeout: Some(NZDuration!(Duration::from_secs(60))),
        }
    }

    // Setters
    /// See [Config]
    pub fn with_seed(self, seed: u64) -> Self {
        let rng: BoxDynRng = Box::new(StdRng::seed_from_u64(seed));
        self.with_rng(rng)
    }

    /// Supply a random source, for example to script the bytes used by a fuzzer.
    ///
    /// Draws can run under the runtime's scheduling, storage or network locks.
    /// A generator that calls back into those operations can deadlock.
    pub fn with_rng(mut self, rng: impl Into<BoxDynRng>) -> Self {
        self.rng = rng.into();
        self
    }

    /// See [Config]
    pub const fn with_cycle(mut self, cycle: NonZeroDuration) -> Self {
        self.cycle = cycle;
        self
    }
    /// See [Config]
    pub const fn with_start_time(mut self, start_time: SystemTime) -> Self {
        self.start_time = start_time;
        self
    }
    /// See [Config]
    pub const fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }
    /// See [Config]
    pub const fn with_catch_panics(mut self, catch_panics: bool) -> Self {
        self.catch_panics = catch_panics;
        self
    }

    /// Configure storage fault injection and the order in which storage mutations take effect.
    ///
    /// When set, the runtime will inject deterministic storage errors based on
    /// the provided configuration. Faults are drawn from the shared RNG, ensuring
    /// reproducible failure patterns for a given seed.
    ///
    /// # Panics
    ///
    /// Panics if [`FaultConfig::reorder_rate`] is one.
    #[track_caller]
    pub const fn with_storage_fault_config(mut self, faults: FaultConfig) -> Self {
        FaultConfig::check_reorder_rate(faults.reorder_rate);
        self.storage_fault_cfg = faults;
        self
    }

    /// Sets the local read buffer target in bytes. A larger read can span multiple
    /// send windows. One byte disables read-ahead for nonempty reads. Defaults to 64 KiB.
    pub const fn with_read_buffer_size(mut self, size: NonZeroUsize) -> Self {
        self.socket.read_buffer_size = size;
        self
    }

    /// Sets the outstanding byte limit per socket direction. Bytes in transit and
    /// bytes waiting for the reader share this limit. Defaults to 64 KiB.
    pub const fn with_send_window_size(mut self, size: NonZeroUsize) -> Self {
        self.socket.send_window_size = size;
        self
    }

    /// Configure the connect timeout for deterministic `Network::dial` calls.
    pub const fn with_connect_timeout(mut self, timeout: Option<NonZeroDuration>) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Configure the read/write timeout bounding deterministic `Sink::send` and `Stream::recv`.
    pub const fn with_read_write_timeout(mut self, timeout: Option<NonZeroDuration>) -> Self {
        self.read_write_timeout = timeout;
        self
    }

    // Getters
    /// The local read buffer target in bytes.
    pub const fn read_buffer_size(&self) -> NonZeroUsize {
        self.socket.read_buffer_size
    }
    /// The outstanding byte limit per socket direction.
    pub const fn send_window_size(&self) -> NonZeroUsize {
        self.socket.send_window_size
    }
    /// See [Config]
    pub const fn connect_timeout(&self) -> Option<NonZeroDuration> {
        self.connect_timeout
    }
    /// See [Config]
    pub const fn read_write_timeout(&self) -> Option<NonZeroDuration> {
        self.read_write_timeout
    }
    /// See [Config]
    pub const fn cycle(&self) -> NonZeroDuration {
        self.cycle
    }
    /// See [Config]
    pub const fn start_time(&self) -> SystemTime {
        self.start_time
    }
    /// See [Config]
    pub const fn timeout(&self) -> Option<Duration> {
        self.timeout
    }
    /// See [Config]
    pub const fn catch_panics(&self) -> bool {
        self.catch_panics
    }

    /// Assert that the configuration is valid.
    pub fn assert(&self) {
        assert!(
            self.start_time >= UNIX_EPOCH,
            "start time must be greater than or equal to unix epoch"
        );
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

type Dns = HashMap<String, Vec<IpAddr>>;

/// Durable state captured for a multi-headed host across a crash or checkpoint.
struct HostCheckpoint {
    storage: MemStorageSnapshot,
    storage_fault_cfg: FaultConfig,
    dns: Dns,
}

/// Shared by all handles issued during one host incarnation.
#[derive(Default)]
pub(crate) struct Revocation(AtomicBool);

impl Revocation {
    pub(crate) fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Reject I/O on a handle whose local host has crashed.
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.is_set() {
            return Err(Error::Closed);
        }
        Ok(())
    }

    /// Only the first caller owns cancellation and the host snapshot.
    pub(crate) fn claim(&self) -> bool {
        #[cfg(test)]
        tests::before_lock();
        !self.0.swap(true, Ordering::AcqRel)
    }
}

/// Runtime state shared by the contexts of one host incarnation.
struct HostState {
    ip: IpAddr,
    /// Shared revocation flag for this host incarnation across context, open blobs, and sockets.
    revoked: Arc<Revocation>,
    auditor: Arc<Auditor>,
    registry: Registry,
    metrics: Metrics,
    network: Network,
    storage: Storage,
    opens: Arc<Opens>,
    dns: Mutex<Dns>,
    shutdown: Shutdown,
}

impl HostState {
    fn new(executor: &Executor, ip: IpAddr, checkpoint: Option<HostCheckpoint>) -> Arc<Self> {
        // Restore durable host state. Every incarnation gets fresh handles.
        let (mem_storage, storage_fault_cfg, dns) = match checkpoint {
            Some(cp) => (
                MemStorage::from_snapshot(cp.storage),
                cp.storage_fault_cfg,
                cp.dns,
            ),
            None => (
                MemStorage::new(),
                executor.default_storage_fault_cfg.clone(),
                HashMap::new(),
            ),
        };
        let revoked = Arc::new(Revocation::default());
        let base_network = SimulatedNetwork::for_host(
            executor.fabric.clone(),
            ip,
            revoked.clone(),
            executor.single,
        );
        let auditor = if executor.single {
            executor.auditor.clone()
        } else {
            executor.auditor.scoped(ip.to_string().as_bytes())
        };

        // Each registry reports its own tasks and the same executor iteration count.
        let mut registry = Registry::new();
        let mut runtime_registry = registry.sub_registry(METRICS_PREFIX);
        let metrics = Metrics::init(&mut runtime_registry, executor.iterations.clone());
        let opens = Arc::new(Opens::with_revoked(revoked.clone()));
        let storage = build_storage(
            mem_storage,
            revoked.clone(),
            executor.rng.clone(),
            storage_fault_cfg,
            auditor.clone(),
            &mut runtime_registry,
        );
        let network = AuditedNetwork::new(base_network, auditor.clone());
        let network = MeteredNetwork::new(network, &mut runtime_registry);
        Arc::new(Self {
            ip,
            revoked,
            auditor,
            registry,
            metrics,
            network,
            storage,
            opens,
            dns: Mutex::new(dns),
            shutdown: Shutdown::new(!executor.single),
        })
    }

    fn is_alive(&self) -> bool {
        !self.revoked.is_set()
    }

    const fn fault_gate(&self) -> &Arc<FaultGate> {
        self.storage.inner().inner().fault_gate()
    }

    const fn fault_config(&self) -> &Arc<RwLock<FaultConfig>> {
        self.storage.inner().inner().config()
    }

    /// Wait for admitted namespace operations, then settle all writes before
    /// releasing any owners that could reenter the runtime.
    fn settle_storage(&self, panics: &mut Panics) -> CrashBuffers {
        let mut buffers = CrashBuffers::default();
        panics.run(|| {
            self.opens.drain();
            self.storage
                .inner()
                .inner()
                .replay(&mut buffers)
                .expect("retaining successful unsynced writes at crash should succeed");
        });
        buffers
    }

    /// Publish the saved image once the old incarnation has released its resources.
    fn finish_crash(&self, executor: &Executor) {
        // A controller can update DNS on either side of this transfer.
        let mut hosts = executor.hosts.lock();
        let checkpoint = HostCheckpoint {
            storage: self.storage.inner().inner().inner().take_snapshot(),
            storage_fault_cfg: self.fault_config().read().clone(),
            dns: take(&mut *self.dns.lock()),
        };
        hosts.insert(self.ip, HostSlot::Crashed(checkpoint));
    }
}

enum HostSlot {
    /// Recovered from a checkpoint and awaiting activation by [World::host].
    Dormant(HostCheckpoint),
    Running(Arc<HostState>),
    Crashed(HostCheckpoint),
}

/// Deterministic runtime that randomly selects tasks to run based on a seed.
pub struct Executor {
    /// A single application owns the executor through the last cleanup callback.
    single: bool,
    /// Only this thread polls tasks. A crash on another thread may wait for a poll to finish.
    poller: std::thread::ThreadId,
    cycle: Duration,
    deadline: Option<SystemTime>,
    iterations: Arc<raw::Counter>,
    auditor: Arc<Auditor>,
    rng: Arc<Mutex<BoxDynRng>>,
    time: Arc<Mutex<SystemTime>>,
    tasks: Arc<Tasks>,
    sleeping: Mutex<BinaryHeap<Alarm>>,
    panicker: Panicker,
    default_storage_fault_cfg: FaultConfig,
    fabric: Arc<Fabric>,
    hosts: Mutex<BTreeMap<IpAddr, HostSlot>>,
    /// Set before teardown so `Drop` hooks cannot create or restart hosts.
    retiring: AtomicBool,
}

impl Executor {
    /// Teardown closes admission before collecting the live hosts to freeze.
    fn hosts_for_admission(&self) -> MutexGuard<'_, BTreeMap<IpAddr, HostSlot>> {
        let hosts = self.hosts.lock();
        if self.retiring.load(Ordering::Acquire) {
            drop(hosts);
            panic!("runtime is retiring");
        }
        hosts
    }

    /// Activate a saved host once, or create a fresh incarnation at a new address.
    fn activate(&self, ip: IpAddr) -> Arc<HostState> {
        let mut hosts = self.hosts_for_admission();
        if !matches!(hosts.get(&ip), None | Some(HostSlot::Dormant(_))) {
            drop(hosts);
            panic!("host IP {ip} already registered");
        }
        let cp = hosts.remove(&ip).map(|slot| {
            let HostSlot::Dormant(cp) = slot else {
                unreachable!()
            };
            cp
        });
        let state = HostState::new(self, ip, cp);
        hosts.insert(ip, HostSlot::Running(state.clone()));
        state
    }

    /// Publish a task only if both the runtime and its optional owner still admit work.
    fn register_task(&self, label: Label, host: Option<Arc<HostState>>, mode: Mode) {
        let id = self.tasks.increment();
        let task = Arc::new(Task {
            id,
            label,
            host,
            mode,
        });

        // The factory can outlive a host crash or the single-host task sweep.
        // Check under the table lock and release it before dropping a rejected future.
        let mut running = self.tasks.running.lock();
        if self.retiring.load(Ordering::Acquire)
            || task.host.as_ref().is_some_and(|owner| !owner.is_alive())
        {
            return;
        }
        running.insert(id, task);
        self.tasks.ready.lock().push(id);
    }

    /// Advance simulated time by [Config::cycle].
    ///
    /// When built with the `external` feature, sleep for [Config::cycle] to let
    /// external processes make progress.
    fn advance_time(&self) -> Result<SystemTime, &'static str> {
        #[cfg(feature = "external")]
        std::thread::sleep(self.cycle);

        let now = self.step(|_| {
            let mut time = self.time.lock();
            let next = time
                .checked_add(self.cycle)
                .ok_or("executor time overflowed")?;
            self.check_deadline(next)?;
            *time = next;
            Ok(next)
        })?;
        trace!(now = now.epoch_millis(), "time advanced");
        Ok(now)
    }

    /// A rejected clock step must not publish time or dispatch events.
    fn check_deadline(&self, current: SystemTime) -> Result<(), &'static str> {
        if self.deadline.is_some_and(|deadline| current >= deadline) {
            return Err("runtime timeout");
        }
        Ok(())
    }

    /// Jump to the next event when idle. An empty schedule means the run stalled.
    fn skip_idle_time(&self, current: SystemTime) -> Result<SystemTime, &'static str> {
        // The fabric includes unclaimed socket notifications in the schedule.
        // Hold it, the alarms and the ready queue stable through the jump.
        #[cfg(test)]
        tests::before_lock();
        let next = self.step(|network| {
            let sleeping = self.sleeping.lock();
            let ready = self.tasks.ready.lock();
            if !ready.is_empty() {
                return Ok(current);
            }
            let alarm = sleeping.peek().map(|alarm| alarm.time);
            let next = network
                .into_iter()
                .chain(alarm)
                .min()
                .ok_or("runtime stalled")?
                .max(current);
            self.check_deadline(next)?;
            *self.time.lock() = next;
            Ok(next)
        })?;

        // A tracing subscriber can use the clock or change the network.
        if next > current {
            trace!(now = next.epoch_millis(), "time skipped");
        }
        Ok(next)
    }

    /// Publish time once, then deliver every notification due at that instant.
    ///
    /// ```text
    /// clock step -> network callbacks -> elapsed alarms -> propagate first panic
    /// ```
    fn step(
        &self,
        advance: impl FnOnce(Option<SystemTime>) -> Result<SystemTime, &'static str>,
    ) -> Result<SystemTime, &'static str> {
        // Collect both sets before a callback can interrupt dispatch.
        let (current, network) = self.fabric.advance_time(advance)?;
        let mut ready = Vec::new();
        {
            let mut sleeping = self.sleeping.lock();
            while let Some(next) = sleeping.peek() {
                if next.time <= current {
                    ready.push(sleeping.pop().unwrap());
                } else {
                    break;
                }
            }
        }

        // Taking each waker at dispatch lets earlier callbacks replace it.
        let alarms = ready.into_iter().filter_map(|alarm| alarm.waker.take());
        wake_all(network.chain(alarms));
        Ok(current)
    }

    /// Wake sleepers until the runtime can make progress.
    ///
    /// Canceling a polled sleep leaves its alarm registered until its deadline. If that alarm
    /// wakes no task, continue to later deadlines before deciding the runtime has stalled.
    ///
    /// When built with the `external` feature, the passage of time is sufficient to continue.
    fn wake_until_progress(&self, mut current: SystemTime) -> Result<(), &'static str> {
        while !cfg!(feature = "external") && self.tasks.ready() == 0 {
            current = self.skip_idle_time(current)?;
        }
        Ok(())
    }
}

/// An artifact that can be used to recover the state of the runtime.
///
/// This is useful when mocking unclean shutdown (while retaining deterministic behavior).
pub struct Checkpoint {
    cycle: Duration,
    deadline: Option<SystemTime>,
    auditor: Arc<Auditor>,
    rng: Arc<Mutex<BoxDynRng>>,
    time: Arc<Mutex<SystemTime>>,
    default_storage_fault_cfg: FaultConfig,
    /// Snapshots for the hosts in this run, keyed by IP.
    hosts: BTreeMap<IpAddr, HostCheckpoint>,
    /// Configured network topology, partitions, offline flags, bandwidth caps, and timeouts.
    network: NetworkCheckpoint,
    catch_panics: bool,
}

impl Checkpoint {
    /// Get a reference to the [Auditor].
    pub fn auditor(&self) -> Arc<Auditor> {
        self.auditor.clone()
    }

    /// Returns the sorted IP addresses of the hosts saved in this checkpoint.
    pub fn hosts(&self) -> Vec<IpAddr> {
        self.hosts.keys().copied().collect()
    }

    /// Create a fresh default runner with an independent copy of this checkpoint's durable storage.
    /// Each runner gets its own clock, RNG, auditor, and fault configuration.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn fork_storage(&self) -> Runner {
        let hosts = self
            .hosts
            .iter()
            .map(|(&ip, cp)| {
                (
                    ip,
                    HostCheckpoint {
                        storage: cp.storage.clone(),
                        storage_fault_cfg: FaultConfig::default(),
                        dns: HashMap::new(),
                    },
                )
            })
            .collect();
        let mut runner = Runner::default();
        runner.checkpoint.hosts = hosts;
        runner
    }
}

/// Runs one application context or a world of independently restartable hosts.
pub struct Runner {
    checkpoint: Checkpoint,
}

impl From<Config> for Runner {
    fn from(cfg: Config) -> Self {
        Self::new(cfg)
    }
}

impl From<Checkpoint> for Runner {
    fn from(checkpoint: Checkpoint) -> Self {
        Self { checkpoint }
    }
}

impl Runner {
    /// Initialize a new `deterministic` runtime with the given seed and cycle duration.
    pub fn new(cfg: Config) -> Self {
        cfg.assert();
        let deadline = cfg.timeout.map(|timeout| {
            cfg.start_time
                .checked_add(timeout)
                .expect("timeout overflowed")
        });
        Self::from(Checkpoint {
            cycle: cfg.cycle.get(),
            deadline,
            auditor: Arc::new(Auditor::default()),
            rng: Arc::new(Mutex::new(cfg.rng)),
            time: Arc::new(Mutex::new(cfg.start_time)),
            default_storage_fault_cfg: cfg.storage_fault_cfg,
            hosts: BTreeMap::new(),
            network: NetworkCheckpoint::new(
                cfg.socket,
                cfg.connect_timeout.map(|d| d.get()),
                cfg.read_write_timeout.map(|d| d.get()),
            ),
            catch_panics: cfg.catch_panics,
        })
    }

    /// Initialize a new `deterministic` runtime with the default configuration
    /// and the provided seed.
    pub fn seeded(seed: u64) -> Self {
        Self::new(Config::default().with_seed(seed))
    }

    /// Initialize a new `deterministic` runtime with the default configuration
    /// but exit after the given timeout.
    pub fn timed(timeout: Duration) -> Self {
        let cfg = Config {
            timeout: Some(timeout),
            ..Config::default()
        };
        Self::new(cfg)
    }

    /// Like [crate::Runner::start], but also returns a [Checkpoint] that can be used
    /// to recover the state of the runtime in a subsequent run.
    ///
    /// # Panics
    ///
    /// Panics on a checkpoint with hosts other than loopback. Use [Self::orchestrate_and_recover]
    /// to restore those hosts.
    pub fn start_and_recover<F, Fut>(self, f: F) -> (Fut::Output, Checkpoint)
    where
        F: FnOnce(Context) -> Fut,
        Fut: Future,
    {
        // Single-host callers may bind any address. They cannot share that authority with peers.
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(
            self.checkpoint.hosts.keys().all(|addr| *addr == ip),
            "use orchestrate to recover a multi-host checkpoint"
        );
        let (executor, panicked) = self.into_executor(true);
        let host = executor.activate(ip);
        let context = Context {
            name: String::new(),
            attributes: Vec::new(),
            executor: Arc::downgrade(&executor),
            tree: Tree::root(),
            host: host.clone(),
            execution: Execution::default(),
        };
        Self::run(executor, Some(host), panicked, || f(context))
    }

    /// Runs a simulation with no implicit hosts. The orchestration future keeps running
    /// even when every host has crashed. Threads using run handles must finish by the
    /// end of task teardown, as in [Self::orchestrate_and_recover].
    ///
    /// ```
    /// use commonware_runtime::{Clock, deterministic::Runner};
    /// use std::{net::Ipv4Addr, time::Duration};
    ///
    /// Runner::seeded(42).orchestrate(|world| async move {
    ///     let node = world.host(Ipv4Addr::LOCALHOST.into());
    ///     node.crash();
    ///     world.sleep(Duration::from_secs(1)).await;
    ///     let context = node.restart();
    ///     assert_eq!(context.ip(), Ipv4Addr::LOCALHOST);
    /// });
    /// ```
    pub fn orchestrate<F, Fut>(self, f: F) -> Fut::Output
    where
        F: FnOnce(World) -> Fut,
        Fut: Future,
    {
        self.orchestrate_and_recover(f).0
    }

    /// Like [Self::orchestrate], with a checkpoint of every host and the network configuration.
    /// On recovery, [World::host] activates each saved host on demand.
    ///
    /// Join threads that use [World], [Host] or [Context] before the controller returns
    /// or from a task destructor during teardown. A worker running [Host::crash] must
    /// finish publishing its host's state before the runner collects the checkpoint.
    pub fn orchestrate_and_recover<F, Fut>(self, f: F) -> (Fut::Output, Checkpoint)
    where
        F: FnOnce(World) -> Fut,
        Fut: Future,
    {
        let (executor, panicked) = self.into_executor(false);
        let world = World {
            executor: Arc::downgrade(&executor),
        };
        Self::run(executor, None, panicked, || f(world))
    }

    fn into_executor(self, single: bool) -> (Arc<Executor>, Panicked) {
        let cp = self.checkpoint;
        let (panicker, panicked) = Panicker::new(cp.catch_panics);
        let fabric = Arc::new(Fabric::restore(
            cp.time.clone(),
            cp.rng.clone(),
            cp.auditor.clone(),
            cp.network,
        ));
        let hosts = cp
            .hosts
            .into_iter()
            .map(|(ip, cp)| (ip, HostSlot::Dormant(cp)))
            .collect();
        let executor = Executor {
            single,
            poller: std::thread::current().id(),
            cycle: cp.cycle,
            deadline: cp.deadline,
            iterations: Arc::new(raw::Counter::default()),
            auditor: cp.auditor,
            rng: cp.rng,
            time: cp.time,
            tasks: Arc::new(Tasks::new()),
            sleeping: Mutex::new(BinaryHeap::new()),
            panicker,
            default_storage_fault_cfg: cp.default_storage_fault_cfg,
            fabric,
            hosts: Mutex::new(hosts),
            retiring: AtomicBool::new(false),
        };
        (Arc::new(executor), panicked)
    }

    /// Polls a borrowed orchestration future alongside the executor's spawned tasks.
    /// The orchestration future can borrow from the caller and stay on this thread.
    fn drive<T>(
        executor: &Executor,
        mut root: Pin<&mut dyn Future<Output = T>>,
    ) -> Result<T, &'static str> {
        // The initial instant can already be at the deadline. Later steps check before publication.
        executor.check_deadline(*executor.time.lock())?;
        loop {
            // Drain all ready tasks
            let mut queue = executor.tasks.drain();

            // Shuffle tasks (if more than one)
            if queue.len() > 1 {
                let mut rng = executor.rng.lock();
                queue.shuffle(&mut *rng);
            }

            // Run all snapshotted tasks
            //
            // This approach is more efficient than randomly selecting a task one-at-a-time
            // because it ensures we don't pull the same pending task multiple times in a row (without
            // processing a different task required for other tasks to make progress).
            trace!(
                iter = executor.iterations.get(),
                tasks = queue.len(),
                "starting loop"
            );
            let mut output = None;
            for id in queue {
                // Lookup the task (it may have completed already)
                let Some(task) = executor.tasks.get(id) else {
                    trace!(id, "skipping missing task");
                    continue;
                };

                // Only host tasks contribute to a host's registry.
                let auditor = task.host.as_ref().map_or(&executor.auditor, |host| {
                    host.metrics.task_polls.get_or_create(&task.label).inc();
                    &host.auditor
                });
                auditor.event(b"process_task", |hasher| {
                    hasher.update(task.id.to_be_bytes());
                    hasher.update(task.label.name());
                });
                trace!(id, "processing task");

                // Only this exact waker lets a socket enqueue the task directly.
                // A combinator can supply a waker that must run its own callback.
                let waker = waker(Arc::new(TaskWaker {
                    task: Arc::downgrade(&task),
                    tasks: Arc::downgrade(&executor.tasks),
                }));
                executor.fabric.set_task(
                    waker.clone(),
                    SocketTask {
                        id,
                        tasks: Arc::downgrade(&executor.tasks),
                    },
                );
                let mut cx = task::Context::from_waker(&waker);

                // Poll the task
                match &task.mode {
                    Mode::Root => {
                        // Poll the root task
                        if let Poll::Ready(result) = root.as_mut().poll(&mut cx) {
                            trace!(id, "root task is complete");
                            output = Some(result);
                            break;
                        }
                    }
                    Mode::Work(future) => {
                        // A worker can revoke the selected host before cancellation reaches
                        // this future. Only a poll already in progress may finish.
                        #[cfg(test)]
                        tests::before_lock();
                        let mut fut_opt = future.lock();
                        if task.host.as_ref().is_some_and(|host| !host.is_alive()) {
                            continue;
                        }
                        let fut = fut_opt.as_mut().expect("a live task must have a future");

                        // Poll the task
                        if fut.as_mut().poll(&mut cx).is_ready() {
                            // Retire the completed task before notifying subscribers.
                            executor.tasks.remove(id);
                            let completed = fut_opt.take();
                            drop(fut_opt);
                            drop(completed);
                            trace!(id, "task is complete");
                            continue;
                        }
                    }
                }

                // Try again later if task is still pending
                trace!(id, "task is still pending");
            }

            // If the root task has completed, exit as soon as possible
            if let Some(output) = output {
                break Ok(output);
            }

            // Advance time and wake sleepers until the runtime can make progress
            let current = executor.advance_time()?;
            executor.wake_until_progress(current)?;

            // Record that we completed another iteration of the event loop.
            executor.iterations.inc();
        }
    }

    fn run<Fut: Future>(
        executor: Arc<Executor>,
        host: Option<Arc<HostState>>,
        panicked: Panicked,
        create: impl FnOnce() -> Fut,
    ) -> (Fut::Output, Checkpoint) {
        // Keep the root pinned through unwinding. Erase its type in the existing allocation
        // so all roots with the same output type share the polling loop and teardown.
        let mut root: Option<LocalBoxFuture<'_, Fut::Output>> = None;
        let mut panics = Panics::default();
        let result = panics.capture(|| {
            let future = root.insert(Box::pin(panicked.interrupt(create())));
            executor.register_task(Label::root(), host, Mode::Root);

            // A diagnostic panic hook can read the clock, inspect the fabric or wake a task.
            Self::drive(&executor, future.as_mut()).unwrap_or_else(|reason| panic!("{reason}"))
        });
        Self::finish(executor, root, result, panics)
    }

    fn finish<T>(
        executor: Arc<Executor>,
        root: Option<LocalBoxFuture<'_, T>>,
        result: Option<T>,
        mut panics: Panics,
    ) -> (T, Checkpoint) {
        // A destructor can still use its context. Keep the executor alive through
        // cancellation even when a callback or storage replay fails.
        //
        //   single   cancel tasks -> freeze hosts -> release owners
        //   multi    freeze hosts -> cancel tasks -> release owners
        executor.retiring.store(true, Ordering::Release);
        let cancel = |panics: &mut Panics| {
            let alarms = take(&mut *executor.sleeping.lock());
            for alarm in alarms {
                panics.run(move || drop(alarm));
            }
            executor.tasks.clear(panics);
            panics.run(move || drop(root));
        };

        let freeze = |panics: &mut Panics| {
            // Retirement prevents new activations. A worker may still finish
            // a crash and publish its image while the other hosts freeze.
            let mut running: Vec<_> = executor
                .hosts
                .lock()
                .values()
                .filter_map(|slot| match slot {
                    HostSlot::Running(state) => Some(state.clone()),
                    _ => None,
                })
                .collect();

            // Revoke every live host before settling any of them. A worker that
            // already claimed an incarnation owns its tasks and its image.
            running.retain(|state| state.revoked.claim());

            // Freeze topology before callbacks can issue more oracle commands.
            // A destructor may join a worker parked on shutdown or a socket.
            let (network, notifications) = executor.fabric.retire();
            if !executor.single {
                panics.run(|| wake_all(running.iter().flat_map(|state| state.shutdown.close())));
            }
            panics.run(|| wake_all(notifications));

            // One host's replay failure must not skip cleanup on another.
            let frozen: Vec<_> = running
                .into_iter()
                .map(|state| {
                    let work = state.settle_storage(panics);
                    (state, work)
                })
                .collect();
            (frozen, network)
        };
        let (frozen, network_checkpoint) = if executor.single {
            cancel(&mut panics);
            freeze(&mut panics)
        } else {
            let snapshot = freeze(&mut panics);
            cancel(&mut panics);
            snapshot
        };

        // Keep the controller available until all storage owners have been released.
        for (state, work) in frozen {
            panics.run(move || drop(work));
            state.finish_crash(&executor);

            // Single-host signals wake directly after the last task and storage owner drops.
            if executor.single {
                panics.run(|| wake_all(state.shutdown.close()));
            }
        }

        // A failed run has no checkpoint. Release its output before unwinding.
        if let Some(payload) = panics.take() {
            panics.run(move || drop(result));
            resume_unwind(payload);
        }
        let output = result.expect("a successful run produced a root output");

        // A worker claimed before retirement must have finished by the end of cancellation.
        let hosts = take(&mut *executor.hosts.lock())
            .into_iter()
            .map(|(ip, slot)| {
                let cp = match slot {
                    HostSlot::Crashed(cp) | HostSlot::Dormant(cp) => cp,
                    HostSlot::Running(_) => unreachable!("all running hosts were frozen"),
                };
                (ip, cp)
            })
            .collect();

        // Assert the context doesn't escape the start() function (behavior
        // is undefined in this case)
        assert!(
            Arc::weak_count(&executor) == 0,
            "executor still has weak references"
        );

        // Extract the executor from the Arc
        let executor = Arc::into_inner(executor).expect("executor still has strong references");

        // Include admitted worker operations and single-host cleanup draws.
        // Detach the digest so surviving handles cannot change the checkpoint.
        let checkpoint = Checkpoint {
            cycle: executor.cycle,
            deadline: executor.deadline,
            auditor: executor.auditor.detached_snapshot(),
            rng: executor.rng,
            time: executor.time,
            default_storage_fault_cfg: executor.default_storage_fault_cfg,
            hosts,
            network: network_checkpoint,
            catch_panics: executor.panicker.catch(),
        };

        (output, checkpoint)
    }
}

impl Default for Runner {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl crate::Runner for Runner {
    type Context = Context;

    fn start<F, Fut>(self, f: F) -> Fut::Output
    where
        F: FnOnce(Self::Context) -> Fut,
        Fut: Future,
    {
        let (output, _) = self.start_and_recover(f);
        output
    }
}

/// The mode of a [Task].
enum Mode {
    Root,
    Work(Mutex<Option<Pin<Box<dyn Future<Output = ()> + Send + 'static>>>>),
}

/// A future being executed by the [Executor].
struct Task {
    id: u128,
    label: Label,
    host: Option<Arc<HostState>>,
    mode: Mode,
}

impl Task {
    // A concurrent wake can hold the task past teardown. Destroy the future here,
    // outside both the task table lock and the future lock.
    fn cancel(&self) {
        if let Mode::Work(future) = &self.mode {
            let retired = future.lock().take();
            drop(retired);
        }
    }
}

/// A socket can publish a direct task wake without invoking a user callback.
#[derive(Clone)]
pub(crate) struct SocketTask {
    id: u128,
    tasks: Weak<Tasks>,
}

impl SocketTask {
    pub(crate) fn schedule(self) {
        let Some(tasks) = self.tasks.upgrade() else {
            return;
        };

        // The table serializes this enqueue with completion and host revocation.
        // No task reference or user-owned future drops under the fabric lock.
        let running = tasks.running.lock();
        if running.contains_key(&self.id) {
            tasks.ready.lock().push(self.id);
        }
    }
}

/// A waker for a [Task].
struct TaskWaker {
    task: Weak<Task>,
    tasks: Weak<Tasks>,
}

impl ArcWake for TaskWaker {
    fn wake_by_ref(arc_self: &Arc<Self>) {
        let (Some(task), Some(tasks)) = (arc_self.task.upgrade(), arc_self.tasks.upgrade()) else {
            return;
        };

        // Check the incarnation under the same lock used to purge its ready entries.
        let mut ready = tasks.ready.lock();
        if task.host.as_ref().is_none_or(|owner| owner.is_alive()) {
            ready.push(task.id);
        }
    }
}

/// A collection of [Task]s that are being executed by the [Executor].
struct Tasks {
    /// The next task id.
    counter: Mutex<u128>,
    /// Tasks ready to be polled.
    ready: Mutex<Vec<u128>>,
    /// All running tasks.
    running: Mutex<BTreeMap<u128, Arc<Task>>>,
}

impl Tasks {
    /// Create a new task queue.
    const fn new() -> Self {
        Self {
            counter: Mutex::new(0),
            ready: Mutex::new(Vec::new()),
            running: Mutex::new(BTreeMap::new()),
        }
    }

    /// Increment the task counter and return the old value.
    fn increment(&self) -> u128 {
        let mut counter = self.counter.lock();
        let old = *counter;
        *counter = counter.checked_add(1).expect("task counter overflow");
        old
    }

    /// Drain all ready tasks.
    fn drain(&self) -> Vec<u128> {
        let mut queue = self.ready.lock();
        let len = queue.len();
        replace(&mut *queue, Vec::with_capacity(len))
    }

    /// The number of ready tasks.
    fn ready(&self) -> usize {
        self.ready.lock().len()
    }

    /// Clone before polling so the task can register more work without holding the table lock.
    fn get(&self, id: u128) -> Option<Arc<Task>> {
        let running = self.running.lock();
        running.get(&id).cloned()
    }

    /// Remove a task.
    fn remove(&self, id: u128) {
        self.running.lock().remove(&id);
    }

    /// Only the executor takes a task's future lock across a poll.
    fn polling_host(&self, host: &Arc<HostState>) -> bool {
        self.running.lock().values().any(|task| {
            task.host
                .as_ref()
                .is_some_and(|owner| Arc::ptr_eq(owner, host))
                && matches!(&task.mode, Mode::Work(future) if future.try_lock().is_none())
        })
    }

    /// Claim the incarnation and its tasks together. Otherwise the teardown
    /// sweep could take the tasks before the crash that owes their cancellation.
    fn revoke_host(&self, host: &Arc<HostState>) -> Option<Vec<Arc<Task>>> {
        let mut running = self.running.lock();
        if !host.revoked.claim() {
            return None;
        }

        // A racing registration must be in the sweep or observe the revocation.
        let removed = running
            .extract_if(.., |_, task| {
                task.host
                    .as_ref()
                    .is_some_and(|owner| Arc::ptr_eq(owner, host))
            })
            .map(|(_, task)| task)
            .collect();

        // Remove wakeups queued before the host was revoked.
        self.ready.lock().retain(|id| running.contains_key(id));
        Some(removed)
    }

    /// Cancel every task with the task table unlocked.
    fn clear(&self, panics: &mut Panics) {
        let tasks = take(&mut *self.running.lock());
        for task in tasks.into_values() {
            panics.run(move || task.cancel());
        }
    }
}

type Network = MeteredNetwork<AuditedNetwork<SimulatedNetwork>>;
type Storage = MeteredStorage<AuditedStorage<FaultyStorage<MemStorage>>>;

/// A blob handle whose open stays exclusive until its final owner drops or the blob is removed.
pub type Blob = MeteredBlob<OpenBlob<AuditedBlob<FaultyBlob<MemBlob>>>>;

fn build_storage(
    inner: MemStorage,
    revoked: Arc<Revocation>,
    rng: Arc<Mutex<BoxDynRng>>,
    faults: FaultConfig,
    auditor: Arc<Auditor>,
    registry: &mut impl Register,
) -> Storage {
    MeteredStorage::new(
        AuditedStorage::new(
            FaultyStorage::new(inner, rng, Arc::new(RwLock::new(faults))).with_revocation(revoked),
            auditor,
        ),
        registry,
    )
}

/// Coordinates hosts and the network independently of any application task.
/// The world shares the hosts' clock, seeded random source and audit log.
///
/// Sampling randomness panics once teardown starts. Avoid drawing from the world
/// in destructors, where a panic can mask the failure that ended the run.
#[derive(Clone)]
pub struct World {
    executor: Weak<Executor>,
}

impl World {
    fn executor(&self) -> Arc<Executor> {
        self.executor.upgrade().expect("executor already dropped")
    }

    fn rng_auditor<'a>(&self, executor: &'a Executor) -> &'a Auditor {
        assert!(
            !executor.retiring.load(Ordering::Acquire),
            "runtime is retiring"
        );
        &executor.auditor
    }

    /// Starts a new host or activates its saved state after checkpoint recovery.
    /// Use [Host::restart] for a host that crashed during this run.
    ///
    /// # Panics
    ///
    /// Panics if the address is unspecified or already in use, or the run is ending.
    pub fn host(&self, ip: IpAddr) -> Host {
        assert!(!ip.is_unspecified(), "host IP must not be unspecified");
        let executor = self.executor();
        executor.activate(ip);
        executor.auditor.event(b"host_create", |hasher| {
            hasher.update(ip.to_string().as_bytes());
        });
        Host {
            ip,
            executor: self.executor.clone(),
        }
    }

    /// Returns the sorted addresses of all hosts, including crashed and dormant hosts.
    pub fn hosts(&self) -> Vec<IpAddr> {
        self.executor().hosts.lock().keys().copied().collect()
    }

    /// Controls links, partitions and bandwidth for this run.
    pub fn network(&self) -> network::Oracle {
        self.executor().fabric.oracle()
    }

    /// Returns the shared audit log.
    pub fn auditor(&self) -> Arc<Auditor> {
        self.executor().auditor.clone()
    }
}

/// Controller for an isolated host within a multi-headed deterministic runtime.
///
/// A host owns its address, storage, metrics, DNS and tasks. Hosts share the
/// executor, clock, random source, audit log and network.
#[derive(Clone)]
pub struct Host {
    ip: IpAddr,
    executor: Weak<Executor>,
}

impl Host {
    fn executor(&self) -> Arc<Executor> {
        self.executor.upgrade().expect("executor already dropped")
    }

    /// Returns the IP address assigned to this host.
    pub const fn ip(&self) -> IpAddr {
        self.ip
    }

    /// Starts an independent supervision tree on this incarnation.
    /// A crash cancels tasks in every tree on the host.
    ///
    /// # Panics
    ///
    /// Panics while the host is crashing, while it is down or during run teardown.
    pub fn context(&self) -> Context {
        let state = {
            let executor = self.executor();
            let hosts = executor.hosts_for_admission();
            match &hosts[&self.ip] {
                HostSlot::Running(state) => state.clone(),
                HostSlot::Crashed(_) => {
                    drop(hosts);
                    panic!("host {} is crashed, call restart() first", self.ip);
                }
                HostSlot::Dormant(_) => unreachable!("a host handle requires activation"),
            }
        };
        assert!(state.is_alive(), "host {} is currently crashing", self.ip);
        Context {
            name: String::new(),
            attributes: Vec::new(),
            executor: self.executor.clone(),
            host: state,
            tree: Tree::root(),
            execution: Execution::default(),
        }
    }

    /// Simulates an abrupt crash of this host.
    ///
    /// Aborts all tasks owned by the host, closes all of its listeners and active network
    /// connections, and settles its storage per its configured [`FaultConfig`]. Calling
    /// `crash` on a crashing or already-crashed host is a no-op.
    ///
    /// Network and storage operations on revoked handles return [`Error::Closed`],
    /// even after restart. Completed operations keep their results. A surviving
    /// peer sees ordinary connection failures.
    ///
    /// A crash on another thread revokes the host before waiting for an active task
    /// poll to finish. During that poll, `stopped()` resolves and sampling randomness
    /// from the revoked context panics. Wait for the crash to return before
    /// restarting the host. Shutdown can be observed before the checkpoint is ready.
    ///
    /// # Panics
    ///
    /// Panics if called from inside a task owned by the host being crashed.
    pub fn crash(&self) {
        let executor = self.executor();

        // Look up the live incarnation without mutating it yet.
        let state = {
            let hosts = executor.hosts.lock();
            match hosts.get(&self.ip) {
                Some(HostSlot::Running(state)) => {
                    if !state.is_alive() {
                        return;
                    }
                    state.clone()
                }
                Some(HostSlot::Crashed(_)) => return,
                Some(HostSlot::Dormant(_)) | None => panic!("host {} is not registered", self.ip),
            }
        };

        // Reject self-crash before revocation. A caught panic must leave the host live.
        assert!(
            std::thread::current().id() != executor.poller || !executor.tasks.polling_host(&state),
            "cannot crash host from within its own task"
        );

        // A racing crash or teardown may have claimed this incarnation since lookup.
        let Some(tasks) = executor.tasks.revoke_host(&state) else {
            return;
        };
        executor.auditor.event(b"host_crash", |hasher| {
            hasher.update(self.ip.to_string().as_bytes());
        });

        // Wake an unpublished signal before waiting on tasks. A stop already
        // notifying its observers owns the rest of that dispatch to avoid reentry.
        let mut panics = Panics::default();
        panics.run(|| wake_all(state.shutdown.close()));
        let retired = state.settle_storage(&mut panics);

        // Finish cancellation even if another task or callback panics.
        panics.run(|| executor.fabric.revoke_host(self.ip));
        for task in tasks {
            panics.run(move || task.cancel());
        }
        panics.run(move || drop(retired));

        // Publish even when cleanup failed so a caught panic cannot strand the host.
        state.finish_crash(&executor);
        panics.resume();
    }

    /// Restarts this host from its durable storage snapshot, crashing it first if running.
    ///
    /// Preserves durable storage, [`FaultConfig`], and DNS mappings while resetting tasks,
    /// network state, metrics, and shutdown signals.
    ///
    /// # Panics
    ///
    /// Panics from a task on this host, during its crash or during runtime teardown.
    pub fn restart(&self) -> Context {
        let executor = self.executor();

        // A crash runs user destructors, so release the host table before entering it.
        self.crash();
        let mut hosts = executor.hosts_for_admission();
        match &hosts[&self.ip] {
            HostSlot::Running(state) if !state.is_alive() => {
                drop(hosts);
                panic!("cannot restart host {} while it is crashing", self.ip)
            }

            // Another controller may have restarted this host after the crash returned.
            HostSlot::Running(_) => {}
            HostSlot::Dormant(_) => unreachable!("a host handle requires activation"),
            HostSlot::Crashed(_) => {
                let Some(HostSlot::Crashed(cp)) = hosts.remove(&self.ip) else {
                    unreachable!()
                };
                executor.auditor.event(b"host_restart", |hasher| {
                    hasher.update(self.ip.to_string().as_bytes());
                });
                let state = HostState::new(&executor, self.ip, Some(cp));
                hosts.insert(self.ip, HostSlot::Running(state));
            }
        }
        drop(hosts);
        self.context()
    }

    /// Computes a CRC32C digest of this host's storage contents.
    pub fn storage_audit(&self) -> Digest {
        let executor = self.executor();
        let hosts = executor.hosts.lock();
        match hosts.get(&self.ip) {
            Some(HostSlot::Running(state)) => state.storage.inner().inner().inner().audit(),
            Some(HostSlot::Crashed(cp)) => cp.storage.audit(),
            Some(HostSlot::Dormant(_)) | None => unreachable!("a host handle requires activation"),
        }
    }

    /// Returns a copy of a blob's durable logical contents on this host.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn logical_blob(&self, partition: &str, name: &[u8]) -> Option<Vec<u8>> {
        let executor = self.executor();
        let hosts = executor.hosts.lock();
        match hosts.get(&self.ip) {
            Some(HostSlot::Running(state)) => state
                .storage
                .inner()
                .inner()
                .inner()
                .logical_blob(partition, name),
            Some(HostSlot::Crashed(cp)) => cp.storage.logical_blob(partition, name),
            Some(HostSlot::Dormant(_)) | None => unreachable!("a host handle requires activation"),
        }
    }

    /// Updates DNS on this host or its saved image, including during a crash.
    /// Updates stop when the whole run begins teardown.
    pub fn resolver_register(&self, host: impl Into<String>, addrs: Option<Vec<IpAddr>>) {
        let executor = self.executor();
        let host = host.into();
        let mut hosts = executor.hosts.lock();
        if executor.retiring.load(Ordering::Acquire) {
            return;
        }
        match hosts.get_mut(&self.ip) {
            Some(HostSlot::Running(state)) => {
                update_dns(&state.auditor, &mut state.dns.lock(), host, addrs);
            }
            Some(HostSlot::Crashed(cp)) => {
                let auditor = executor.auditor.scoped(self.ip.to_string().as_bytes());
                update_dns(&auditor, &mut cp.dns, host, addrs);
            }
            Some(HostSlot::Dormant(_)) | None => unreachable!("a host handle requires activation"),
        }
    }
}

fn update_dns(auditor: &Auditor, dns: &mut Dns, host: String, addrs: Option<Vec<IpAddr>>) {
    auditor.event(b"resolver_register", |hasher| {
        hasher.update(host.as_bytes());
        hasher.update(addrs.encode());
    });
    match addrs {
        Some(addrs) => {
            dns.insert(host, addrs);
        }
        None => {
            dns.remove(&host);
        }
    }
}

/// Application view of one host incarnation. Restarting the host revokes existing
/// handles. An application in a multi-host run cannot sample randomness after
/// revocation. The infallible RNG panics to protect the shared sequence.
pub struct Context {
    name: String,
    attributes: Vec<(String, String)>,
    executor: Weak<Executor>,
    host: Arc<HostState>,
    tree: Arc<Tree>,
    execution: Execution,
}

impl Context {
    fn rng_auditor(&self, executor: &Executor) -> &Auditor {
        assert!(
            executor.single || self.host.is_alive(),
            "cannot sample RNG from revoked host context"
        );
        &self.host.auditor
    }

    /// Returns the host's IP address. Single-host runs use `127.0.0.1`.
    pub fn ip(&self) -> IpAddr {
        self.host.ip
    }

    /// Upgrade Weak reference to [Executor].
    fn executor(&self) -> Arc<Executor> {
        self.executor.upgrade().expect("executor already dropped")
    }

    /// Get a reference to [Metrics].
    fn metrics(&self) -> &Metrics {
        &self.host.metrics
    }

    /// Get a reference to the [Auditor].
    pub fn auditor(&self) -> Arc<Auditor> {
        self.executor().auditor.clone()
    }

    /// Compute a [Crc32] digest of this incarnation's storage. After a crash,
    /// the contents move to the image accessible through [Host::storage_audit].
    pub fn storage_audit(&self) -> Digest {
        self.host.storage.inner().inner().inner().audit()
    }

    /// Copy the durable contents of a blob in this incarnation. Returns `None`
    /// if the blob is missing, its header is invalid or the image moved to [Host].
    #[cfg(any(test, feature = "test-utils"))]
    pub fn logical_blob(&self, partition: &str, name: &[u8]) -> Option<Vec<u8>> {
        self.host
            .storage
            .inner()
            .inner()
            .inner()
            .logical_blob(partition, name)
    }

    /// Control storage faults and mutation ordering for this host incarnation.
    /// Cloned contexts share one policy. A restarted host gets a fresh oracle.
    pub fn storage(&self) -> storage::Oracle {
        storage::Oracle {
            gate: self.host.fault_gate().clone(),
            config: self.host.fault_config().clone(),
            revoked: self.host.revoked.clone(),
        }
    }

    // The controller can edit a revoked host's table until it moves into the
    // checkpoint. Check the application's authority under that same lock.
    fn dns(&self) -> Option<MutexGuard<'_, Dns>> {
        #[cfg(test)]
        tests::before_lock();
        let dns = self.host.dns.lock();
        self.host.is_alive().then_some(dns)
    }

    /// Register a DNS mapping for a hostname.
    ///
    /// If `addrs` is `None`, the mapping is removed.
    /// If `addrs` is `Some`, the mapping is added or updated.
    pub fn resolver_register(&self, host: impl Into<String>, addrs: Option<Vec<IpAddr>>) {
        let host = host.into();
        if let Some(mut dns) = self.dns() {
            update_dns(&self.host.auditor, &mut dns, host, addrs);
        }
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
        // Get metrics
        let (label, metric) = spawn_metrics!(self);

        // A destructor can attempt to spawn after the runner detached its tasks.
        let executor = self.executor();
        if !self.host.is_alive() || executor.retiring.load(Ordering::Acquire) {
            return Handle::closed(metric);
        }

        // Track supervision before resetting configuration
        let parent = Arc::clone(&self.tree);
        self.execution = Execution::default();
        let (child, aborted) = Tree::child(&parent);
        if aborted {
            return Handle::closed(metric);
        }
        self.tree = child;

        // Spawn the task (we don't care about Model)
        let guard = FactoryGuard::new(&parent, metric);
        let host = self.host.clone();
        let future = f(self);

        // Publication rechecks liveness after the user factory returns.
        let (f, handle) = Handle::init(
            future,
            guard.disarm(),
            executor.panicker.clone(),
            Arc::clone(&parent),
        );
        executor.register_task(label, Some(host), Mode::Work(Mutex::new(Some(Box::pin(f)))));

        handle
    }

    /// Cooperatively signals this host's shutdown listeners (`Host::crash` performs hard revocation).
    async fn stop(self, value: i32, timeout: Option<Duration>) -> Result<(), Error> {
        if self.host.is_alive() {
            self.host.auditor.event(b"stop", |hasher| {
                hasher.update(value.to_be_bytes());
            });
        }
        let stop_resolved = self
            .host
            .shutdown
            .stop(value, &self.host.revoked)
            .ok_or(Error::Closed)?;

        // Wait for all tasks to complete or the timeout to fire
        let timeout_future = timeout.map_or_else(
            || futures::future::Either::Right(futures::future::pending()),
            |duration| futures::future::Either::Left(self.sleep(duration)),
        );
        select! {
            result = stop_resolved => {
                result.map_err(|_| Error::Closed)?;
                Ok(())
            },
            _ = timeout_future => Err(Error::Timeout),
        }
    }

    fn stopped(&self) -> Signal {
        if self.host.is_alive() {
            self.host.auditor.event(b"stopped", |_| {});
        }
        self.host.shutdown.stopped(&self.host.revoked)
    }
}

// Rayon permits one permanent registry registration per OS thread. Cache the pool that
// registered the executor thread so later requests and runners reuse it.
commonware_utils::thread_local_cache!(static THREAD_POOL: ThreadPool);

/// Returns the single-threaded pool the executor thread registered with, created on first use.
///
/// All pool work executes inline on the executor thread, so a larger pool would only
/// add permanently unstarted workers.
fn shared_thread_pool() -> Result<ThreadPool, ThreadPoolBuildError> {
    let pool = Cached::take(
        &THREAD_POOL,
        || {
            ThreadPoolBuilder::new(NZUsize!(1))
                .use_current_thread()
                .build()
                .map(Arc::new)
        },
        |_| Ok(()),
    )?;
    Ok(Arc::clone(&pool))
}

/// Spawning threads would be nondeterministic, so the pool has no background workers. The
/// executor thread registers itself as its sole member and all work executes inline.
///
/// Rayon's current-thread registration is permanent and per-OS-thread, so only one pool can ever
/// execute work on the executor thread. Every request (including from a later runner on the same
/// thread) returns a strategy on that single-threaded pool with its planning parallelism set
/// independently. The planning parallelism controls adaptive decisions and the planning of
/// batches and tiles, while Rayon executes all work on the sole registered thread. The returned
/// strategy is therefore tied to the executor thread.
impl crate::Strategizer for Context {
    fn strategy(&self, parallelism: NonZeroUsize) -> Rayon {
        Rayon::with_pool(
            shared_thread_pool().expect("failed to create deterministic Rayon thread pool"),
        )
        .with_parallelism(parallelism)
    }
}

impl crate::Supervisor for Context {
    fn child(&self, label: &'static str) -> Self {
        let (tree, _) = Tree::child(&self.tree);
        Self {
            name: child_label(&self.name, label),
            attributes: self.attributes.clone(),
            executor: self.executor.clone(),
            host: self.host.clone(),
            tree,
            execution: Execution::default(),
        }
    }

    fn with_attribute(mut self, key: &'static str, value: impl std::fmt::Display) -> Self {
        // Validate label format (must match [a-zA-Z][a-zA-Z0-9_]*)
        validate_label(key);

        // Add the attribute to the list of attributes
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
        if !self.host.is_alive() {
            return Registered::detached(metric);
        }
        let name = name.into();
        let help = help.into();
        self.host.auditor.event(b"register", |hasher| {
            hasher.update(name.as_bytes());
            hasher.update(help.as_bytes());
            for (k, v) in &self.attributes {
                hasher.update(k.as_bytes());
                hasher.update(v.as_bytes());
            }
        });
        let metric = Arc::new(metric);
        self.host.registry.register(
            prefixed_name(&self.name, &name),
            help,
            self.attributes.clone(),
            metric,
        )
    }

    fn encode(&self) -> String {
        if !self.host.is_alive() {
            return String::new();
        }
        self.host.auditor.event(b"encode", |_| {});
        self.host.registry.encode()
    }
}

struct Sleeper {
    executor: Weak<Executor>,
    time: SystemTime,
    waker: Option<Arc<AtomicWaker>>,
}

impl Sleeper {
    /// Upgrade Weak reference to [Executor].
    fn executor(&self) -> Arc<Executor> {
        self.executor.upgrade().expect("executor already dropped")
    }
}

struct Alarm {
    time: SystemTime,
    waker: Arc<AtomicWaker>,
}

impl PartialEq for Alarm {
    fn eq(&self, other: &Self) -> bool {
        self.time.eq(&other.time)
    }
}

impl Eq for Alarm {}

impl PartialOrd for Alarm {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Alarm {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reverse the ordering for min-heap
        other.time.cmp(&self.time)
    }
}

impl Future for Sleeper {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let executor = self.executor();

        // A worker can take over this sleep as the executor fires its only alarm.
        // Register before checking the clock so this poll sees the deadline or gets a wake.
        if let Some(waker) = &self.waker {
            #[cfg(test)]
            tests::before_lock();
            waker.register(cx.waker());
        }
        if *executor.time.lock() >= self.time {
            self.waker = None;
            return Poll::Ready(());
        }

        // The first pending poll installs the only alarm for this sleep.
        if self.waker.is_none() {
            let waker = Arc::new(AtomicWaker::new());
            waker.register(cx.waker());
            #[cfg(test)]
            tests::before_lock();

            // A step publishes time before draining the heap. Under the heap lock
            // we either see the deadline or install the alarm before that drain.
            let mut alarms = executor.sleeping.lock();
            if *executor.time.lock() >= self.time {
                return Poll::Ready(());
            }

            // Teardown must not inherit a late waker for a future deadline.
            if executor.retiring.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            alarms.push(Alarm {
                time: self.time,
                waker: waker.clone(),
            });
            self.waker = Some(waker);
        }
        Poll::Pending
    }
}

// Both handles advance on one clock and draw from one random sequence.
// The handle that requested each draw supplies its audit scope.
macro_rules! impl_clock_and_rng {
    ($ty:ty) => {
        impl Clock for $ty {
            fn current(&self) -> SystemTime {
                *self.executor().time.lock()
            }

            fn sleep(
                &self,
                duration: Duration,
            ) -> impl Future<Output = ()> + Send + 'static + use<> {
                let deadline = self
                    .current()
                    .checked_add(duration)
                    .expect("overflow when setting wake time");
                self.sleep_until(deadline)
            }

            fn sleep_until(
                &self,
                deadline: SystemTime,
            ) -> impl Future<Output = ()> + Send + 'static + use<> {
                Sleeper {
                    executor: self.executor.clone(),
                    time: deadline,
                    waker: None,
                }
            }
        }

        impl $ty {
            fn draw<R>(&self, name: &[u8], sample: impl FnOnce(&mut BoxDynRng) -> R) -> R {
                let executor = self.executor();
                #[cfg(test)]
                tests::before_lock();

                // Check authority in draw order. A queued caller can lose its
                // incarnation while a replacement consumes the next word.
                let mut rng = executor.rng.lock();
                self.rng_auditor(&executor)
                    .event(b"rand", |hasher| hasher.update(name));
                sample(&mut rng)
            }
        }

        impl TryRng for $ty {
            type Error = Infallible;

            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(self.draw(b"next_u32", Rng::next_u32))
            }

            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(self.draw(b"next_u64", Rng::next_u64))
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
                self.draw(b"fill_bytes", |rng| rng.fill_bytes(dest));
                Ok(())
            }
        }

        impl TryCryptoRng for $ty {}
    };
}

impl_clock_and_rng!(Context);
impl_clock_and_rng!(World);

/// A future that resolves when a given target time is reached.
///
/// If the future is not ready at the target time, the future is blocked until the target time is reached.
#[cfg(feature = "external")]
#[pin_project]
struct Waiter<F: Future> {
    sleeper: Sleeper,
    #[pin]
    future: F,
    ready: Option<F::Output>,
    started: bool,
}

#[cfg(feature = "external")]
impl<F> Future for Waiter<F>
where
    F: Future + Send,
{
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();

        // Poll once with a noop waker so the future can register interest or start work
        // without being able to wake this task before the sampled delay expires. Any ready
        // value is cached and only released after the sleeper's deadline.
        if !*this.started {
            *this.started = true;
            let waker = noop_waker();
            let mut cx_noop = task::Context::from_waker(&waker);
            if let Poll::Ready(value) = this.future.as_mut().poll(&mut cx_noop) {
                *this.ready = Some(value);
            }
        }

        // Only allow the task to progress once the sampled delay has elapsed.
        std::task::ready!(Pin::new(this.sleeper).poll(cx));

        // If the underlying future completed during the noop pre-poll, surface the cached value.
        if let Some(value) = this.ready.take() {
            return Poll::Ready(value);
        }

        // Block the current thread until the future reschedules itself, keeping polling
        // deterministic with respect to executor time.
        let blocker = Blocker::new();
        loop {
            let waker = waker(blocker.clone());
            let mut cx_block = task::Context::from_waker(&waker);
            match this.future.as_mut().poll(&mut cx_block) {
                Poll::Ready(value) => {
                    break Poll::Ready(value);
                }
                Poll::Pending => blocker.wait(),
            }
        }
    }
}

#[cfg(feature = "external")]
impl Pacer for Context {
    fn pace<'a, F, T>(&'a self, latency: Duration, future: F) -> impl Future<Output = T> + Send + 'a
    where
        F: Future<Output = T> + Send + 'a,
        T: Send + 'a,
    {
        // Compute target time
        let target = self
            .executor()
            .time
            .lock()
            .checked_add(latency)
            .expect("overflow when setting wake time");

        Waiter {
            sleeper: Sleeper {
                executor: self.executor.clone(),
                time: target,
                waker: None,
            },
            future,
            ready: None,
            started: false,
        }
    }
}

impl crate::Network for Context {
    type Listener = ListenerOf<Network>;

    async fn bind(&self, socket: SocketAddr) -> Result<Self::Listener, Error> {
        self.host.network.bind(socket).await
    }

    async fn dial(
        &self,
        socket: SocketAddr,
    ) -> Result<(crate::SinkOf<Self>, crate::StreamOf<Self>), Error> {
        self.host.network.dial(socket).await
    }
}

impl crate::Resolver for Context {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, Error> {
        let result = self.dns().ok_or(Error::Closed)?.get(host).cloned();

        // Update the auditor
        self.host.auditor.event(b"resolve", |hasher| {
            hasher.update(host.as_bytes());
            hasher.update(result.encode());
        });
        result.ok_or_else(|| Error::ResolveFailed(host.to_string()))
    }
}

impl crate::Storage for Context {
    type Blob = Blob;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: std::ops::RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        // A span subscriber can crash the host before a blob operation starts.
        // Keep the returned handle's revocation check inside metering.
        //
        //   blob call -> enter span -> check incarnation -> audit -> sample faults
        let result = self
            .host
            .storage
            .open_versioned_with(partition, async {
                // Settle a previous open before admitting its replacement. Keep the
                // retired buffers until the namespace lock has been released.
                let mut settled = Retired::default();
                let audited = self.host.storage.inner();
                let opened = self.host.opens.open(
                    partition,
                    name,
                    || audited.inner().settle_reopen(partition, name, &mut settled),
                    audited.open_versioned_with(
                        partition,
                        name,
                        versions.clone(),
                        audited
                            .inner()
                            .open_versioned_unsettled(partition, name, versions),
                    ),
                )?;

                // Finish the namespace transaction before releasing any byte owners.
                let retired = audited.inner().admit(partition, name);
                let opened = opened.finish();
                drop(retired);
                drop(settled);
                Ok(opened)
            })
            .await;
        self.host.fault_gate().observe(result).await
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        let audited = self.host.storage.inner();
        let mut retired = Retired::default();
        let result = self.host.opens.remove(
            partition,
            name,
            audited.remove_with(
                partition,
                name,
                audited
                    .inner()
                    .remove_retired(partition, name, &mut retired),
            ),
        );
        drop(retired);
        self.host.fault_gate().observe(result).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.host.revoked.check()?;
        let result = self.host.storage.scan(partition).await;
        self.host.fault_gate().observe(result).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "external")]
    use crate::FutureExt;
    use crate::{
        Blob, IoBuf, Listener as _, Metrics as _, Network as _, ReadOptions, Resolver, Runner as _,
        Sink as _, Spawner as _, Storage, Strategizer, Stream as _, Supervisor as _, WriteOptions,
        deterministic, reschedule,
        storage::faulty::{PartialWriteMode, WriteConfig},
        telemetry::metrics::Counter,
    };
    use bytes::Bytes;
    use commonware_macros::test_traced;
    use commonware_parallel::{Strategy, mocks::Explorer};
    #[cfg(feature = "external")]
    use commonware_utils::channel::mpsc;
    use commonware_utils::{NZUsize, ScriptedRng, channel::oneshot, probability};
    #[cfg(feature = "external")]
    use futures::StreamExt;
    #[cfg(not(feature = "external"))]
    use futures::stream::StreamExt as _;
    use futures::{
        FutureExt as _,
        future::{pending, ready},
        stream::FuturesUnordered,
    };
    use std::{
        cell::Cell,
        collections::HashSet,
        net::Ipv6Addr,
        panic::{AssertUnwindSafe, catch_unwind},
        rc::Rc,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tracing_subscriber::layer::SubscriberExt as _;

    #[rstest::rstest]
    #[case::open_named(true, true)]
    #[case::open_partition(true, false)]
    #[case::remove_named(false, true)]
    #[case::remove_partition(false, false)]
    fn test_logical_open_namespace_handoff(#[case] open_first: bool, #[case] named: bool) {
        Runner::default().start(|context| async move {
            // Nonempty durable contents distinguish the unlinked incarnation from its replacement.
            let (seed, _) = context.open("partition", b"blob").await.unwrap();
            seed.write_at(0, b"saved", WriteOptions::SYNC)
                .await
                .unwrap();
            drop(seed);

            // Pause between the namespace operation and its registration update to check that
            // a competing operation cannot observe only half of the transaction.
            let name = named.then_some(b"blob".as_slice());
            let worker_context = context.child("namespace");
            let competing_context = context.child("competing");
            let (entered, entering) = std::sync::mpsc::channel();
            let (release, released) = std::sync::mpsc::channel();
            let (observed, observing) = std::sync::mpsc::channel();
            let operation = move |context: Context, open| async move {
                if open {
                    Some(context.open("partition", b"blob").await.unwrap())
                } else {
                    context.remove("partition", name).await.unwrap();
                    None
                }
            };

            // Both operations run on scoped threads so the coordinator can release a held registry.
            // The contender observes the registry only after the worker reaches its handoff.
            let (worker, competing) = std::thread::scope(move |scope| {
                let worker = scope.spawn(move || {
                    worker_context.host.opens.pause_namespace(entered, released);
                    operation(worker_context, open_first)
                        .now_or_never()
                        .unwrap()
                });
                entering.recv().unwrap();
                let competing = scope.spawn(move || {
                    competing_context.host.opens.watch_registry(observed);
                    operation(competing_context, !open_first)
                        .now_or_never()
                        .unwrap()
                });

                // A held registry requires releasing its owner before joining the contender.
                // At an unlocked handoff, the contender completes before the owner continues.
                let locked = observing.recv().unwrap();
                if locked {
                    release.send(()).unwrap();
                }
                let competing = competing.join().unwrap();
                if !locked {
                    release.send(()).unwrap();
                }
                (worker.join().unwrap(), competing)
            });

            // Opening before removal preserves access to the old contents. Opening after
            // removal must return a fresh incarnation.
            let (old, current) = if open_first {
                let (old, len) = worker.unwrap();
                assert_eq!(len, 5);
                assert_eq!(
                    old.read_at(0, 5, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce(),
                    b"saved"
                );
                let (current, len) = context.open("partition", b"blob").await.unwrap();
                assert_eq!(len, 0);
                (Some(old), current)
            } else {
                let (current, len) = competing.unwrap();
                assert_eq!(len, 0);
                (None, current)
            };

            // An old handle's cleanup cannot release the replacement's logical open.
            let current = Arc::new(current);
            let retained = current.clone();
            drop(old);
            drop(current);
            assert!(matches!(
                context.open("partition", b"blob").await,
                Err(Error::BlobAlreadyOpen(p, n)) if p == "partition" && n == "626c6f62"
            ));

            // Dropping the replacement's last owner permits reopening its durable contents.
            retained
                .write_at(0, b"new", WriteOptions::SYNC)
                .await
                .unwrap();
            drop(retained);
            let (reopened, len) = context.open("partition", b"blob").await.unwrap();
            assert_eq!(len, 3);
            assert_eq!(
                reopened
                    .read_at(0, 3, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"new"
            );
        });
    }

    #[rstest::rstest]
    #[case::retained(false)]
    #[case::synced(true)]
    fn test_logical_open_releases_retained_mutations(#[case] sync: bool) {
        // Keep unsynced writes eligible for crash replay without injecting write failures, and
        // pin the reopen that discards them.
        let cfg = Config::default().with_storage_fault_config(
            FaultConfig::default()
                .reopen_flush(probability!(0.0))
                .write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                }),
        );
        let (_, checkpoint) = Runner::new(cfg).start_and_recover(|context| async move {
            // The range sync persists only the middle byte of the overwrite. Reopening must
            // discard the unsynced fragments excluded from that durable snapshot.
            let (blob, _) = context.open("partition", b"blob").await.unwrap();
            let blob = Arc::new(blob);
            blob.write_at(0, b"saved", WriteOptions::SYNC)
                .await
                .unwrap();
            blob.write_at(0, b"stale", WriteOptions::default())
                .await
                .unwrap();
            blob.write_at(2, b"X", WriteOptions::SYNC).await.unwrap();
            let retained = blob.clone();
            drop(blob);
            drop(retained);

            // Retained write fragments must not keep a logical open alive.
            let (reopened, len) = context.open("partition", b"blob").await.unwrap();
            let reopened = Arc::new(reopened);
            assert_eq!(len, 5);
            assert_eq!(
                reopened
                    .read_at(0, 5, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"saXed"
            );
            let retained = reopened.clone();
            drop(reopened);

            // Duplicate opens contribute to the runtime audit.
            let before = context.auditor().state();
            assert!(matches!(
                context.open("partition", b"blob").await,
                Err(Error::BlobAlreadyOpen(_, _))
            ));
            assert_ne!(before, context.auditor().state());

            // Mutations on the new open must supersede the admitted snapshot.
            if sync {
                retained
                    .write_at(0, b"fresh", WriteOptions::default())
                    .await
                    .unwrap();
                retained.sync().await.unwrap();
            }
        });

        // Crash replay must not restore fragments excluded by the successful reopen.
        Runner::from(checkpoint).start(|context| async move {
            let (blob, len) = context.open("partition", b"blob").await.unwrap();
            assert_eq!(len, 5);
            assert_eq!(
                blob.read_at(0, 5, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                if sync { b"fresh" } else { b"saXed" }
            );
        });
    }

    #[rstest::rstest]
    #[case::remove("remove")]
    #[case::remove_partition("remove_partition")]
    #[case::admit("admit")]
    fn test_retired_write_owner_releases_other_blob(#[case] operation: &'static str) {
        struct Owner<B> {
            data: Vec<u8>,
            _blob: B,
            released: Arc<std::sync::atomic::AtomicBool>,
        }

        impl<B> AsRef<[u8]> for Owner<B> {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }

        impl<B> Drop for Owner<B> {
            fn drop(&mut self) {
                self.released.store(true, Ordering::SeqCst);
            }
        }

        // Retain successful writes so each namespace operation has payload owners to retire.
        let faults = FaultConfig::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        });
        Runner::new(Config::default().with_storage_fault_config(faults)).start(
            |context| async move {
                // The retained payload keeps b open, making its destruction re-enter the registry.
                let (a, _) = context.open("partition", b"a").await.unwrap();
                let (b, _) = context.open("partition", b"b").await.unwrap();
                let b = Arc::new(b);
                let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let payload = Bytes::from_owner(Owner {
                    data: b"saved".to_vec(),
                    _blob: b.clone(),
                    released: released.clone(),
                });
                a.write_at(0, payload, WriteOptions::default())
                    .await
                    .unwrap();

                // Give partition removal evidence under both names.
                if operation == "remove_partition" {
                    b.write_at(0, b"second", WriteOptions::default())
                        .await
                        .unwrap();
                }
                drop(b);
                assert!(!released.load(Ordering::SeqCst));

                // Retiring a's payload must release the namespace lock before destroying it,
                // so b can release its open.
                if operation == "remove" {
                    context.remove("partition", Some(b"a")).await.unwrap();
                } else if operation == "remove_partition" {
                    context.remove("partition", None).await.unwrap();
                } else {
                    assert_eq!(operation, "admit");
                    drop(a);
                    drop(context.open("partition", b"a").await.unwrap());
                }

                // Both payload destruction and release of b's open must finish before returning.
                assert!(released.load(Ordering::SeqCst));
                drop(context.open("partition", b"b").await.unwrap());
            },
        );
    }

    #[rstest::rstest]
    #[case::sync("sync")]
    #[case::start_sync("start_sync")]
    #[case::overwrite("overwrite")]
    fn test_sync_retirement_progresses_with_namespace_open(#[case] operation: &'static str) {
        /// Signals retirement before releasing another blob's open.
        struct Owner<B> {
            data: Vec<u8>,
            _blob: B,
            retiring: std::sync::mpsc::Sender<()>,
        }

        impl<B> AsRef<[u8]> for Owner<B> {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }

        impl<B> Drop for Owner<B> {
            fn drop(&mut self) {
                self.retiring.send(()).unwrap();
            }
        }

        // Keep the payload until a durability operation retires its write.
        let faults = FaultConfig::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        });
        Runner::new(Config::default().with_storage_fault_config(faults)).start(
            |context| async move {
                // Retiring a's write drops the last owner of b and needs the open registry.
                let (a, _) = context.open("partition", b"a").await.unwrap();
                let (b, _) = context.open("partition", b"b").await.unwrap();
                let b = Arc::new(b);
                let (retiring, retired) = std::sync::mpsc::channel();
                a.write_at(
                    0,
                    Bytes::from_owner(Owner {
                        data: b"saved".to_vec(),
                        _blob: b.clone(),
                        retiring,
                    }),
                    WriteOptions::default(),
                )
                .await
                .unwrap();
                drop(b);

                // Hold the registry while opening c, before admission locks the pending mutations.
                let (entered, entering) = std::sync::mpsc::channel();
                let (release, released) = std::sync::mpsc::channel();
                let namespace = context.child("namespace");
                let opener = std::thread::spawn(move || {
                    namespace.host.opens.pause_namespace(entered, released);
                    drop(
                        namespace
                            .open("partition", b"c")
                            .now_or_never()
                            .unwrap()
                            .unwrap(),
                    );
                });
                entering.recv().unwrap();

                // Retire a's payload concurrently, forcing b's cleanup to wait for the registry.
                let mutator = std::thread::spawn(move || {
                    if operation == "sync" {
                        a.sync().now_or_never().unwrap().unwrap();
                    } else if operation == "start_sync" {
                        a.start_sync()
                            .now_or_never()
                            .unwrap()
                            .now_or_never()
                            .unwrap()
                            .unwrap();
                    } else {
                        assert_eq!(operation, "overwrite");
                        a.write_at(0, b"fresh", WriteOptions::SYNC)
                            .now_or_never()
                            .unwrap()
                            .unwrap();
                    }
                });

                // The signal precedes b's cleanup. Let c continue so both operations can finish
                // only if retirement has released the pending-mutation lock.
                retired.recv().unwrap();
                release.send(()).unwrap();
                mutator.join().unwrap();
                opener.join().unwrap();
                drop(context.open("partition", b"b").await.unwrap());
            },
        );
    }

    async fn task(i: usize) -> usize {
        for _ in 0..5 {
            reschedule().await;
        }
        i
    }

    fn run_tasks(tasks: usize, runner: deterministic::Runner) -> (String, Vec<usize>) {
        runner.start(|context| async move {
            let mut handles = FuturesUnordered::new();
            for i in 0..=tasks - 1 {
                handles.push(context.child("task").spawn(move |_| task(i)));
            }

            let mut outputs = Vec::new();
            while let Some(result) = handles.next().await {
                outputs.push(result.unwrap());
            }
            assert_eq!(outputs.len(), tasks);
            (context.auditor().state(), outputs)
        })
    }

    fn run_with_seed(seed: u64) -> (String, Vec<usize>) {
        let executor = deterministic::Runner::seeded(seed);
        run_tasks(5, executor)
    }

    fn run_with_metric(name: &'static str, help: &'static str) -> String {
        deterministic::Runner::default().start(|context| async move {
            let _: Registered<raw::Counter> = context.register(name, help, raw::Counter::default());
            context.auditor().state()
        })
    }

    #[test]
    fn test_auditor_separates_metric_fields() {
        let state_a = run_with_metric("a", "bc");
        let state_b = run_with_metric("ab", "c");

        assert_ne!(state_a, state_b);
    }

    #[test]
    fn test_auditor_separates_events() {
        // Event boundaries must distinguish separate events from fields of a single event.
        let split = Auditor::default();
        split.event(b"a", |hasher| hasher.update(b"x"));
        split.event(b"b", |_| {});

        let joined = Auditor::default();
        joined.event(b"a", |hasher| {
            hasher.update(b"x");
            hasher.update(b"b");
        });

        assert_ne!(split.state(), joined.state());
    }

    #[test]
    fn test_auditor_state_preserves_history() {
        let observed = Auditor::default();
        let uninterrupted = Auditor::default();
        assert_eq!(observed.state(), "00000000");

        // Reading the fingerprint repeatedly must neither reset nor advance the audit.
        observed.event(b"a", |hasher| hasher.update(b"x"));
        let before = observed.state();
        assert_eq!(before.len(), 8);
        assert_eq!(before, observed.state());
        observed.event(b"b", |hasher| hasher.update(b"y"));

        // The same history must match even when no intermediate fingerprint was read.
        uninterrupted.event(b"a", |hasher| hasher.update(b"x"));
        uninterrupted.event(b"b", |hasher| hasher.update(b"y"));
        assert_ne!(observed.state(), before);
        assert_eq!(observed.state(), uninterrupted.state());
    }

    #[test]
    fn test_auditor_ignores_buffer_chunking() {
        // Physical buffer boundaries must not affect the audit of the same logical payload.
        let contiguous = Auditor::default();
        contiguous.event(b"send", |hasher| hasher.update(b"abcd"));

        let chunked = Auditor::default();
        let bufs = IoBufs::from(vec![
            IoBuf::from(b"a".to_vec()),
            IoBuf::from(b"bc".to_vec()),
            IoBuf::from(b"d".to_vec()),
        ]);
        chunked.event(b"send", |hasher| hasher.update_bufs(&bufs));
        assert_eq!(contiguous.state(), chunked.state());

        // A content change must still be detected when the payload length is unchanged.
        let different = Auditor::default();
        different.event(b"send", |hasher| hasher.update(b"abce"));
        assert_ne!(contiguous.state(), different.state());
    }

    #[test]
    fn test_same_seed_same_order() {
        // Generate initial outputs
        let mut outputs = Vec::new();
        for seed in 0..1000 {
            let output = run_with_seed(seed);
            outputs.push(output);
        }

        // Ensure they match
        for seed in 0..1000 {
            let output = run_with_seed(seed);
            assert_eq!(output, outputs[seed as usize]);
        }
    }

    #[test_traced("TRACE")]
    fn test_different_seeds_different_order() {
        let output1 = run_with_seed(12345);
        let output2 = run_with_seed(54321);
        assert_ne!(output1, output2);
    }

    #[cfg(not(feature = "external"))]
    #[rstest::rstest]
    #[case::dial(true)]
    #[case::alarm(false)]
    fn test_clock_notifies_due_sleep_after_callback_panic(#[case] dial: bool) {
        struct PanicOnWake;
        impl ArcWake for PanicOnWake {
            fn wake_by_ref(_: &Arc<Self>) {
                panic!("first deadline");
            }
        }

        // Both deadlines expire in the same clock step.
        let first = Duration::from_millis(1);
        let config = Config::default()
            .with_connect_timeout(Some(NZDuration!(first)))
            .with_cycle(NZDuration!(Duration::from_millis(3)));
        let count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let seen = count.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config).orchestrate(|world| async move {
                let a = world.host(Ipv4Addr::LOCALHOST.into()).context();
                let target = IpAddr::from([10, 0, 0, 2]);
                world
                    .network()
                    .add_link(
                        a.ip(),
                        target,
                        network::Link::ZERO.with_behavior(network::Behavior::Blackhole),
                    )
                    .unwrap();

                // A failed callback must not skip a different sleeper at the published time.
                let wake = waker(Arc::new(PanicOnWake));
                let mut cx = task::Context::from_waker(&wake);
                let mut connect = Box::pin(a.dial(SocketAddr::new(target, 8080)));
                let mut sleep = Box::pin(world.sleep(first));
                if dial {
                    assert!(connect.as_mut().poll(&mut cx).is_pending());
                } else {
                    assert!(sleep.as_mut().poll(&mut cx).is_pending());
                }
                let mut second = Box::pin(world.sleep(Duration::from_millis(2)));
                assert!(
                    second
                        .as_mut()
                        .poll(&mut task::Context::from_waker(&waker(seen)))
                        .is_pending()
                );
                pending::<()>().await;
            });
        }));

        // The caller sees the first failure after both notifications.
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"first deadline")
        );
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_alarm_min_heap() {
        // Populate heap
        let now = SystemTime::now();
        let alarms = vec![
            Alarm {
                time: now + Duration::new(10, 0),
                waker: Arc::new(AtomicWaker::new()),
            },
            Alarm {
                time: now + Duration::new(5, 0),
                waker: Arc::new(AtomicWaker::new()),
            },
            Alarm {
                time: now + Duration::new(15, 0),
                waker: Arc::new(AtomicWaker::new()),
            },
            Alarm {
                time: now + Duration::new(5, 0),
                waker: Arc::new(AtomicWaker::new()),
            },
        ];
        let mut heap = BinaryHeap::new();
        for alarm in alarms {
            heap.push(alarm);
        }

        // Verify min-heap
        let mut sorted_times = Vec::new();
        while let Some(alarm) = heap.pop() {
            sorted_times.push(alarm.time);
        }
        assert_eq!(
            sorted_times,
            vec![
                now + Duration::new(5, 0),
                now + Duration::new(5, 0),
                now + Duration::new(10, 0),
                now + Duration::new(15, 0),
            ]
        );
    }

    struct WakeCount(AtomicUsize);

    impl ArcWake for WakeCount {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn test_sleep_refreshes_one_alarm_after_repolling() {
        Runner::default().start(|context| async move {
            // Count notifications separately for the initial and final pollers.
            let first = Arc::new(WakeCount(AtomicUsize::new(0)));
            let latest = Arc::new(WakeCount(AtomicUsize::new(0)));
            let mut sleep = context.sleep(Duration::from_millis(10)).boxed();

            // Changing the poller's waker must reuse the existing alarm.
            for counter in [&first, &latest].into_iter().cycle().take(100) {
                assert!(
                    sleep
                        .poll_unpin(&mut task::Context::from_waker(&waker(counter.clone())))
                        .is_pending()
                );
            }
            assert_eq!(context.executor().sleeping.lock().len(), 1);

            // Once due, the sleep must notify only its latest poller and resolve.
            context.sleep(Duration::from_millis(20)).await;
            assert_eq!(first.0.load(Ordering::Relaxed), 0);
            assert_eq!(latest.0.load(Ordering::Relaxed), 1);
            assert!(futures::poll!(&mut sleep).is_ready());
        });
    }

    #[test]
    fn test_clock_errors_leave_time_unchanged() {
        let (executor, _panicked) = Runner::timed(Duration::from_millis(1)).into_executor(false);
        let start = *executor.time.lock();

        // Report errors to the runner after releasing all clock and scheduling locks.
        assert_eq!(executor.skip_idle_time(start), Err("runtime stalled"));
        assert_eq!(executor.advance_time(), Err("runtime timeout"));
        assert_eq!(*executor.time.lock(), start);
    }

    #[rstest::rstest]
    #[case::first(false)]
    #[case::replacement(true)]
    fn test_sleep_expires_during_registration(#[case] replace: bool) {
        Runner::default().orchestrate(|world| async move {
            // A replacement starts with an alarm registered to another waker.
            let mut sleep = world.sleep(Duration::from_millis(1)).boxed();
            if replace {
                assert!(futures::poll!(&mut sleep).is_pending());
            }

            // Advance to the deadline before this poll can publish its registration.
            let executor = world.executor();
            BEFORE_LOCK.set(Some(Box::new(move || {
                executor.advance_time().unwrap();
            })));
            let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
            let task = waker(wakes.clone());
            let result = sleep.poll_unpin(&mut task::Context::from_waker(&task));
            assert!(result.is_ready() || wakes.0.load(Ordering::Relaxed) != 0);
        });
    }

    #[test]
    fn test_dropped_sleeper_before_live_deadline() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (started_sender, started_receiver) = oneshot::channel();
            let sleeper = context.child("sleeper").spawn(|context| async move {
                let mut sleepers = FuturesUnordered::new();
                sleepers.push(context.sleep(Duration::from_secs(1)));
                started_sender.send(()).unwrap();
                sleepers.next().await;
            });

            // Waiting for the signal ensures the child registered its alarm before being aborted.
            started_receiver.await.unwrap();
            sleeper.abort();

            // The stale child alarm must not prevent a later live alarm from firing.
            context.sleep(Duration::from_secs(2)).await;
        });
    }

    #[cfg(not(feature = "external"))]
    #[test]
    #[should_panic(expected = "runtime timeout")]
    fn test_dropped_sleeper_beyond_timeout() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let (started_sender, started_receiver) = oneshot::channel();
            let sleeper = context.child("sleeper").spawn(|context| async move {
                let mut sleep = Box::pin(context.sleep(Duration::from_secs(20)));
                assert!(sleep.as_mut().now_or_never().is_none());
                started_sender.send(()).unwrap();
                sleep.await;
            });

            started_receiver.await.unwrap();
            sleeper.abort();
            pending::<()>().await;
        });
    }

    #[test]
    #[should_panic(expected = "runtime timeout")]
    fn test_timeout() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            loop {
                context.sleep(Duration::from_secs(1)).await;
            }
        });
    }

    /// Removing a blob frees its name while the removed handle lives.
    #[test]
    fn test_removed_blob_reopens_while_handle_alive() {
        deterministic::Runner::default().start(|context| async move {
            let (old, _) = context.open("partition", b"blob").await.unwrap();
            old.write_at(0, b"old", WriteOptions::default())
                .await
                .unwrap();
            context.remove("partition", None).await.unwrap();
            let (current, len) = context.open("partition", b"blob").await.unwrap();
            assert_eq!(len, 0);

            // Cleanup of the removed handle must not affect writes through its replacement.
            drop(old);
            current
                .write_at(0, b"new", WriteOptions::default())
                .await
                .unwrap();
            current.sync().await.unwrap();
            let read = current
                .read_at(0, 3, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read.as_ref(), b"new");
        });
    }

    #[test]
    fn test_recover_synced_storage_persists() {
        // Initialize the first runtime
        let executor1 = deterministic::Runner::default();
        let partition = "test_partition";
        let name = b"test_blob";
        let data = b"Hello, world!";

        // Run some tasks, sync storage, and recover the runtime
        let (state, checkpoint) = executor1.start_and_recover(|context| async move {
            let (blob, _) = context.open(partition, name).await.unwrap();
            blob.write_at(0, data, WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            context.auditor().state()
        });

        // Verify auditor state is the same
        assert_eq!(state, checkpoint.auditor.state());

        // Check that synced storage persists after recovery
        let executor = Runner::from(checkpoint);
        executor.start(|context| async move {
            let (blob, len) = context.open(partition, name).await.unwrap();
            assert_eq!(len, data.len() as u64);
            let read = blob
                .read_at(0, data.len(), ReadOptions::default())
                .await
                .unwrap();
            assert_eq!(read.coalesce(), data);
        });
    }

    #[test]
    fn test_fork_storage_isolated() {
        let (_, checkpoint) = Runner::default().start_and_recover(|context| async move {
            let (blob, _) = context.open("partition", b"blob").await.unwrap();
            blob.write_at(0, b"seed", WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
        });

        // Removing the blob in one fork leaves the original contents available to the next.
        for _ in 0..2 {
            checkpoint.fork_storage().start(|context| async move {
                assert_eq!(context.logical_blob("partition", b"blob").unwrap(), b"seed");
                context.remove("partition", Some(b"blob")).await.unwrap();
            });
        }
    }

    #[test]
    #[should_panic(expected = "goodbye")]
    fn test_recover_panic_handling() {
        // Initialize the first runtime
        let executor1 = deterministic::Runner::default();
        let (_, checkpoint) = executor1.start_and_recover(|_| async move {
            reschedule().await;
        });

        // Ensure that panic setting is preserved
        let executor = Runner::from(checkpoint);
        executor.start(|_| async move {
            panic!("goodbye");
        });
    }

    #[test]
    fn test_recover_unsynced_storage_does_not_persist() {
        // Initialize the first runtime
        let executor = deterministic::Runner::default();
        let partition = "test_partition";
        let name = b"test_blob";
        let data = b"Hello, world!";

        // Run some tasks without syncing storage
        let (_, checkpoint) = executor.start_and_recover(|context| async move {
            let (blob, _) = context.open(partition, name).await.unwrap();
            blob.write_at(0, data, WriteOptions::default())
                .await
                .unwrap();
        });

        // Recover the runtime
        let executor = Runner::from(checkpoint);

        // Check that unsynced storage does not persist after recovery
        executor.start(|context| async move {
            let (_, len) = context.open(partition, name).await.unwrap();
            assert_eq!(len, 0);
        });
    }

    #[test]
    fn test_recover_snapshots_fault_configuration() {
        let (stale, checkpoint) =
            deterministic::Runner::default().start_and_recover(|context| async move {
                let oracle = context.storage();
                oracle.set_config(FaultConfig::default().open(probability!(1.0)));
                oracle
            });

        // A retired oracle keeps its last live settings even if a caller replaces them.
        stale.set_config(FaultConfig::default());
        assert_eq!(stale.config().open_rate, Some(probability!(1.0)));

        // The recovered host applies the same policy through a fresh oracle.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            assert!(matches!(
                context.open("fault_config", b"blob").await,
                Err(Error::Io(_))
            ));
        });
    }

    #[test]
    fn test_storage_reorders_pending_mutations_by_default() {
        // Two overlapping writes pending at once land in an order chosen from the seed, unless the
        // configuration pins call order.
        let last_writer = |faults: Option<FaultConfig>| {
            (0..32u64)
                .map(|seed| {
                    let mut cfg = Config::default().with_seed(seed);
                    if let Some(faults) = faults.clone() {
                        cfg = cfg.with_storage_fault_config(faults);
                    }
                    Runner::new(cfg).start(|context| async move {
                        let (blob, _) = context.open("reorder", b"blob").await.unwrap();
                        let (first, second) = futures::join!(
                            blob.write_at(0, vec![1u8; 4], WriteOptions::default()),
                            blob.write_at(0, vec![2u8; 4], WriteOptions::default()),
                        );
                        first.unwrap();
                        second.unwrap();
                        let read = blob.read_at(0, 4, ReadOptions::default()).await.unwrap();
                        read.coalesce().as_ref()[0]
                    })
                })
                .collect::<HashSet<_>>()
        };
        assert_eq!(last_writer(None), [1, 2].into());
        assert_eq!(last_writer(Some(FaultConfig::in_call_order())), [2].into());
    }

    /// Open a blob, leave an unsynced write in it, drop it, and return what the next open sees.
    fn reopen_after_unsynced_write(seed: u64, faults: FaultConfig) -> (u64, Option<Vec<u8>>) {
        let cfg = Config::default()
            .with_seed(seed)
            .with_storage_fault_config(faults);
        Runner::new(cfg).start(|context| async move {
            let (blob, _) = context.open("reopen", b"blob").await.unwrap();
            blob.write_at(0, b"data", WriteOptions::default())
                .await
                .unwrap();
            drop(blob);

            let (blob, len) = context.open("reopen", b"blob").await.unwrap();
            if len == 0 {
                return (len, None);
            }
            let read = blob.read_at(0, 4, ReadOptions::default()).await.unwrap();
            (len, Some(read.coalesce().as_ref().to_vec()))
        })
    }

    #[test]
    fn test_reopen_flushes_or_discards_unsynced_writes() {
        // By default a reopen keeps the dropped open's unsynced write whole or discards it.
        let outcomes: HashSet<_> = (0..32)
            .map(|seed| reopen_after_unsynced_write(seed, FaultConfig::default()))
            .collect();
        assert_eq!(outcomes, [(0, None), (4, Some(b"data".to_vec()))].into());

        // The rate pins either outcome.
        for seed in 0..8 {
            let flushed = FaultConfig::default().reopen_flush(probability!(1.0));
            assert_eq!(
                reopen_after_unsynced_write(seed, flushed),
                (4, Some(b"data".to_vec()))
            );
            assert_eq!(
                reopen_after_unsynced_write(seed, FaultConfig::in_call_order()),
                (0, None)
            );
        }
    }

    #[test]
    fn test_reopen_flush_survives_crash_and_retires_evidence() {
        // Both unsynced writes are retained by a crash in issue order, unless a flush made the
        // later one durable first. A replay must not then restore the earlier write over it, even
        // when the open that flushed them fails and admits nothing.
        let faults = FaultConfig::default()
            .reopen_flush(probability!(1.0))
            .write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.5),
                mode: PartialWriteMode::Subset,
            });
        for seed in 0..16 {
            let cfg = Config::default()
                .with_seed(seed)
                .with_storage_fault_config(faults.clone());
            let ((), checkpoint) = Runner::new(cfg).start_and_recover(|context| async move {
                let (blob, _) = context.open("flush", b"blob").await.unwrap();
                blob.write_at(0, b"aaaa", WriteOptions::default())
                    .await
                    .unwrap();
                blob.write_at(0, b"bbbb", WriteOptions::default())
                    .await
                    .unwrap();
                drop(blob);
                context.storage().set_open_rate(Some(probability!(1.0)));
                assert!(context.open("flush", b"blob").await.is_err());
            });
            Runner::from(checkpoint).start(|context| async move {
                context.storage().set_config(FaultConfig::default());
                let (blob, len) = context.open("flush", b"blob").await.unwrap();
                assert_eq!(len, 4);
                let read = blob.read_at(0, 4, ReadOptions::default()).await.unwrap();
                assert_eq!(read.coalesce().as_ref(), b"bbbb");
            });
        }
    }

    #[test]
    fn test_reopen_flush_skips_live_and_removed_opens() {
        let faults = FaultConfig::default().reopen_flush(probability!(1.0));
        Runner::new(Config::default().with_storage_fault_config(faults)).start(
            |context| async move {
                // A second open while the first is alive is rejected and flushes nothing.
                let (blob, _) = context.open("flush", b"live").await.unwrap();
                blob.write_at(0, b"data", WriteOptions::default())
                    .await
                    .unwrap();
                assert!(matches!(
                    context.open("flush", b"live").await,
                    Err(Error::BlobAlreadyOpen(..))
                ));
                assert_eq!(context.logical_blob("flush", b"live"), Some(Vec::new()));
                drop(blob);

                // A removed blob forgets its dropped open, so the next open starts empty.
                let (blob, _) = context.open("flush", b"removed").await.unwrap();
                blob.write_at(0, b"data", WriteOptions::default())
                    .await
                    .unwrap();
                drop(blob);
                context.remove("flush", Some(b"removed")).await.unwrap();
                let (_, len) = context.open("flush", b"removed").await.unwrap();
                assert_eq!(len, 0);
            },
        );
    }

    #[test]
    fn test_reopen_flush_retires_crash_evidence_when_live_matches_durable() {
        // Script the resize fault draw not to fail (u64::MAX) while still retaining it for crash
        // replay (0), then let reopen_flush succeed (0 < 0.5).
        let cfg = Config::default()
            .with_rng(ScriptedRng::new([u64::MAX, 0, 0]))
            .with_storage_fault_config(
                FaultConfig::in_call_order().reopen_flush(probability!(0.5)),
            );
        let ((), checkpoint) = Runner::new(cfg).start_and_recover(|context| async move {
            let (blob, _) = context.open("flush", b"same").await.unwrap();
            blob.write_at(0, b"aaaa", WriteOptions::SYNC).await.unwrap();

            // Record an unsynced resize(2) as crash evidence, then restore live bytes to "aaaa"
            // so live matches durable while crash evidence still holds Resize(2).
            context.storage().set_resize_faults(Some(ResizeConfig {
                failure_rate: probability!(0.5),
                partial_rate: probability!(0.0),
            }));
            blob.resize(2).await.unwrap();
            context.storage().set_resize_faults(None);
            blob.write_at(0, b"aaaa", WriteOptions::default())
                .await
                .unwrap();
            drop(blob);

            // Fail the reopen after settle_reopen so admit does not run. The reopen flush must
            // still retire the earlier Resize(2) evidence.
            context.storage().set_open_rate(Some(probability!(1.0)));
            assert!(context.open("flush", b"same").await.is_err());
        });
        Runner::from(checkpoint).start(|context| async move {
            context.storage().set_config(FaultConfig::in_call_order());
            let (blob, len) = context.open("flush", b"same").await.unwrap();
            assert_eq!(len, 4);
            let read = blob.read_at(0, 4, ReadOptions::default()).await.unwrap();
            assert_eq!(read.coalesce().as_ref(), b"aaaa");
        });
    }

    #[test]
    fn test_reopen_sampling_failure_releases_owner_outside_registry() {
        struct Owner(Host, Arc<Opens>, std::sync::mpsc::Sender<bool>);
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }
        impl Drop for Owner {
            fn drop(&mut self) {
                // A crash drains this same registry. Report a held lock without blocking.
                let locked = self.1.registry_locked();
                if !locked {
                    self.0.crash();
                }
                self.2.send(locked).unwrap();
            }
        }

        // The write defers once. Reopening settles it before drawing for the dirty flush.
        let config = Config::default().with_rng(ScriptedRng::new([0]));
        let (tx, rx) = std::sync::mpsc::channel();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config).orchestrate(|world| async move {
                let host = world.host(Ipv4Addr::LOCALHOST.into());
                let ctx = host.context();
                let (blob, _) = ctx.open("a", b"b").await.unwrap();
                let bytes = Bytes::from_owner(Owner(host, ctx.host.opens.clone(), tx));
                assert!(
                    blob.write_at(0, bytes, WriteOptions::default())
                        .now_or_never()
                        .is_none()
                );
                drop(blob);
                let _ = ctx.open("a", b"b").await;
            });
        }));

        // Preserve the original failure even when the byte owner crashes its host.
        assert!(
            crate::utils::extract_panic_message(&*result.unwrap_err()).contains("scripted RNG")
        );
        assert_eq!(rx.try_recv(), Ok(false));
    }

    #[rstest::rstest]
    #[case::open_reopen("open_reopen")]
    #[case::open_failed("open_failed")]
    #[case::open_duplicate("open_duplicate")]
    #[case::remove("remove")]
    #[case::remove_failed("remove_failed")]
    #[case::crash("crash")]
    fn test_deferred_write_owner_releases_other_blob_on_namespace_ops(#[case] op: &'static str) {
        struct Owner<B: crate::Blob> {
            data: Vec<u8>,
            blob: B,
            released: Arc<std::sync::atomic::AtomicBool>,
        }

        impl<B: crate::Blob> AsRef<[u8]> for Owner<B> {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }

        impl<B: crate::Blob> Drop for Owner<B> {
            fn drop(&mut self) {
                // Re-entering storage here deadlocks if any caller drops deferred owners while
                // still holding the accepted-mutations mutex.
                let _ = self
                    .blob
                    .read_at(0, 1, ReadOptions::default())
                    .now_or_never();
                self.released.store(true, Ordering::SeqCst);
            }
        }

        // Script the first poll of write_at to defer (sample 0 < reorder_rate 0.5) so the write
        // stays pending in accepted after its future is dropped.
        let cfg = Config::default()
            .with_rng(ScriptedRng::new([0, u64::MAX, u64::MAX, u64::MAX]))
            .with_storage_fault_config(
                FaultConfig::default()
                    .reorder(probability!(0.5))
                    .reopen_flush(probability!(0.0)),
            );
        Runner::new(cfg).start(|context| async move {
            let (a, _) = context.open("partition", b"a").await.unwrap();
            let (b, _) = context.open("partition", b"b").await.unwrap();
            let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let payload = Bytes::from_owner(Owner {
                data: b"saved".to_vec(),
                blob: b,
                released: released.clone(),
            });

            // Poll once so the write is accepted and deferred, then drop its future.
            {
                let write = a.write_at(0, payload, WriteOptions::default());
                futures::pin_mut!(write);
                assert!(futures::poll!(write).is_pending());
            }
            assert!(!released.load(Ordering::SeqCst));

            if op == "open_duplicate" {
                // A rejected duplicate open must not settle the live blob's deferred write under
                // the namespace lock.
                assert!(matches!(
                    context.open("partition", b"a").await,
                    Err(Error::BlobAlreadyOpen(_, _))
                ));
                assert!(!released.load(Ordering::SeqCst));
                a.sync().await.unwrap();
                assert!(released.load(Ordering::SeqCst));
                let _ = context.open("partition", b"b").await.unwrap();
                return;
            }

            // Drop handle a so the namespace op settles its deferred write and drops Owner(b) only
            // after releasing the namespace lock.
            drop(a);
            match op {
                "open_reopen" => {
                    let _ = context.open("partition", b"a").await.unwrap();
                }
                "open_failed" => {
                    context.storage().set_open_rate(Some(probability!(1.0)));
                    assert!(context.open("partition", b"a").await.is_err());
                    context.storage().set_open_rate(None);
                }
                "remove" => {
                    context.remove("partition", Some(b"a")).await.unwrap();
                }
                "remove_failed" => {
                    context.storage().set_remove_rate(Some(probability!(1.0)));
                    assert!(context.remove("partition", Some(b"a")).await.is_err());
                }
                "crash" => {
                    // Simulate crash settlement directly while a deferred write is still queued,
                    // ensuring Owner(b) drops after releasing the accepted queue mutex.
                    context.host.storage.inner().inner().crash().unwrap();
                }
                _ => unreachable!(),
            }
            assert!(released.load(Ordering::SeqCst));
            let _ = context.open("partition", b"b").await.unwrap();
        });
    }

    #[test]
    fn test_crash_replay_releases_multichunk_owner_outside_storage_locks() {
        struct Owner<B> {
            data: Vec<u8>,
            _blob: B,
            released: Arc<std::sync::atomic::AtomicBool>,
        }

        impl<B> AsRef<[u8]> for Owner<B> {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }

        impl<B> Drop for Owner<B> {
            fn drop(&mut self) {
                self.released.store(true, Ordering::SeqCst);
            }
        }

        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let released_in_run = released.clone();
        let cfg = Config::default().with_storage_fault_config(FaultConfig::in_call_order().write(
            WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            },
        ));
        let ((), checkpoint) = Runner::new(cfg).start_and_recover(move |context| async move {
            let (a, _) = context.open("partition", b"a").await.unwrap();
            let (b, _) = context.open("partition", b"b").await.unwrap();

            // Multi-chunk retained write whose first chunk owns the last handle to blob b.
            // During crash replay, advancing past the first chunk must not drop Owner(b) while
            // memory::Storage locks are held.
            let payload = crate::IoBufs::from(vec![
                crate::IoBuf::from(Bytes::from_owner(Owner {
                    data: b"head".to_vec(),
                    _blob: b,
                    released: released_in_run,
                })),
                crate::IoBuf::from(b"tail".as_slice()),
            ]);
            a.write_at(0, payload, WriteOptions::default())
                .await
                .unwrap();
            drop(a);
        });
        assert!(released.load(Ordering::SeqCst));
        Runner::from(checkpoint).start(|context| async move {
            let (a, len) = context.open("partition", b"a").await.unwrap();
            assert_eq!(len, 8);
            assert_eq!(
                a.read_at(0, 8, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                b"headtail"
            );
        });
    }

    #[test]
    fn test_recover_retained_successful_resize() {
        let retained_resize = [u64::MAX, 0];
        // The script covers fault draws only, so mutations apply in call order.
        let cfg = deterministic::Config::default()
            .with_rng(ScriptedRng::new(retained_resize))
            .with_storage_fault_config(FaultConfig::default().reorder(probability!(0.0)).resize(
                ResizeConfig {
                    failure_rate: probability!(0.5),
                    partial_rate: probability!(0.0),
                },
            ));
        let (_, checkpoint) =
            deterministic::Runner::new(cfg).start_and_recover(|context| async move {
                let (blob, _) = context.open("crash_resize", b"blob").await.unwrap();
                blob.write_at(0, b"abcdefgh", WriteOptions::SYNC)
                    .await
                    .unwrap();
                blob.resize(3).await.unwrap();
            });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let (blob, len) = context.open("crash_resize", b"blob").await.unwrap();
            assert_eq!(len, 3);
            assert_eq!(
                blob.read_at(0, 3, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"abc"
            );
        });
    }

    #[test]
    fn test_recover_random_crash_writes_is_seeded_and_epoch_scoped() {
        const STABLE_LEN: usize = 32;
        const PENDING_LEN: usize = 256;

        fn run(seed: u64) -> (Vec<u8>, Digest) {
            let cfg = deterministic::Config::default()
                .with_seed(seed)
                .with_storage_fault_config(FaultConfig::default().write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(0.5),
                    mode: PartialWriteMode::Subset,
                }));
            let (_, checkpoint) =
                deterministic::Runner::new(cfg).start_and_recover(|context| async move {
                    let (blob, _) = context.open("crash_epoch", b"blob").await.unwrap();
                    blob.write_at(0, vec![0xA5; STABLE_LEN], WriteOptions::default())
                        .await
                        .unwrap();
                    blob.sync().await.unwrap();
                    blob.write_at(
                        STABLE_LEN as u64,
                        vec![0x5A; PENDING_LEN],
                        WriteOptions::default(),
                    )
                    .await
                    .unwrap();
                });

            deterministic::Runner::from(checkpoint).start(|context| async move {
                let (blob, len) = context.open("crash_epoch", b"blob").await.unwrap();
                let mut bytes = vec![0; STABLE_LEN + PENDING_LEN];
                let len = usize::try_from(len).unwrap();
                let durable = blob
                    .read_at(0, len, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce();
                bytes[..durable.len()].copy_from_slice(durable.as_ref());
                (bytes, context.storage_audit())
            })
        }

        let first = run(12345);
        let second = run(12345);
        let different = run(54321);
        assert_eq!(first, second);
        assert_ne!(first.0, different.0);
        assert!(first.0[..STABLE_LEN].iter().all(|&byte| byte == 0xA5));
        assert!(first.0[STABLE_LEN..].contains(&0));
        assert!(first.0[STABLE_LEN..].contains(&0x5A));
    }

    #[test]
    fn test_recover_dns_mappings_persist() {
        // Initialize the first runtime
        let executor = deterministic::Runner::default();
        let host = "example.com";
        let addrs = vec![
            IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 2)),
        ];

        // Register DNS mapping and recover the runtime
        let (state, checkpoint) = executor.start_and_recover({
            let addrs = addrs.clone();
            |context| async move {
                context.resolver_register(host, Some(addrs));
                context.auditor().state()
            }
        });

        // Verify auditor state is the same
        assert_eq!(state, checkpoint.auditor.state());

        // Check that DNS mappings persist after recovery
        let executor = Runner::from(checkpoint);
        executor.start(move |context| async move {
            let resolved = context.resolve(host).await.unwrap();
            assert_eq!(resolved, addrs);
        });
    }

    #[test]
    fn test_recover_time_persists() {
        // Initialize the first runtime
        let executor = deterministic::Runner::default();
        let duration_to_sleep = Duration::from_secs(10);

        // Sleep for some time and recover the runtime
        let (time_before_recovery, checkpoint) = executor.start_and_recover(|context| async move {
            context.sleep(duration_to_sleep).await;
            context.current()
        });

        // Check that the time advanced correctly before recovery
        assert_eq!(
            time_before_recovery.duration_since(UNIX_EPOCH).unwrap(),
            duration_to_sleep
        );

        // Check that the time persists after recovery
        let executor2 = Runner::from(checkpoint);
        executor2.start(move |context| async move {
            assert_eq!(context.current(), time_before_recovery);

            // Advance time further
            context.sleep(duration_to_sleep).await;
            assert_eq!(
                context.current().duration_since(UNIX_EPOCH).unwrap(),
                duration_to_sleep * 2
            );
        });
    }

    #[test]
    #[should_panic(expected = "executor still has weak references")]
    fn test_context_return() {
        // Initialize runtime
        let executor = deterministic::Runner::default();

        // Start runtime
        let context = executor.start(|context| async move {
            // Attempt to recover before the runtime has finished
            context
        });

        // Should never get this far
        drop(context);
    }

    #[test]
    fn test_default_time_zero() {
        // Initialize runtime
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Check that the time is zero
            assert_eq!(
                context.current().duration_since(UNIX_EPOCH).unwrap(),
                Duration::ZERO
            );
        });
    }

    #[test]
    fn test_start_time() {
        // Initialize runtime with default config
        let executor_default = deterministic::Runner::default();
        executor_default.start(|context| async move {
            assert_eq!(context.current(), UNIX_EPOCH);
        });

        // Initialize runtime with custom start time
        let start_time = UNIX_EPOCH + Duration::from_secs(100);
        let cfg = Config::default().with_start_time(start_time);
        let executor = deterministic::Runner::new(cfg);
        executor.start(move |context| async move {
            // Check that the time matches the custom start time
            assert_eq!(context.current(), start_time);
        });
    }

    #[test]
    #[should_panic(expected = "start time must be greater than or equal to unix epoch")]
    fn test_bad_start_time() {
        let cfg = Config::default().with_start_time(UNIX_EPOCH - Duration::from_secs(1));
        deterministic::Runner::new(cfg);
    }

    #[cfg(not(feature = "external"))]
    #[test]
    #[should_panic(expected = "runtime stalled")]
    fn test_stall() {
        // Initialize runtime
        let executor = deterministic::Runner::default();

        // Start runtime
        executor.start(|_| async move {
            pending::<()>().await;
        });
    }

    #[cfg(not(feature = "external"))]
    #[test]
    #[should_panic(expected = "runtime stalled")]
    fn test_external_simulated() {
        // Initialize runtime
        let executor = deterministic::Runner::default();

        // Create a thread that waits for 1 second
        let (tx, rx) = oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            tx.send(()).unwrap();
        });

        // Start runtime
        executor.start(|_| async move {
            rx.await.unwrap();
        });
    }

    #[cfg(feature = "external")]
    #[test]
    fn test_paced_future_moves_between_tasks() {
        Runner::timed(Duration::from_secs(1)).start(|context| async move {
            // An immediately ready payload makes the pacing timer the only wakeup source.
            let clock = context.child("clock");
            let latency = Duration::from_millis(10);
            let deadline = context.current() + latency;
            let mut future = async move { async { 7 }.pace(&clock, latency).await }.boxed();

            // Register the source task's waker before transferring the pending future.
            // The destination must receive the timer's eventual notification.
            assert!(futures::poll!(&mut future).is_pending());
            let moved = context.child("moved").spawn(move |_| future);

            // Changing tasks must preserve both the result and the pacing deadline.
            assert_eq!(moved.await.unwrap(), 7);
            assert!(context.current() >= deadline);
        });
    }

    #[cfg(feature = "external")]
    #[test]
    fn test_external_realtime() {
        // Initialize runtime
        let executor = deterministic::Runner::default();

        // Create a thread that waits for 1 second
        let (tx, rx) = oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            tx.send(()).unwrap();
        });

        // Start runtime
        executor.start(|_| async move {
            rx.await.unwrap();
        });
    }

    #[cfg(feature = "external")]
    #[test]
    fn test_external_realtime_variable() {
        // Initialize runtime
        let executor = deterministic::Runner::default();

        // Start runtime
        executor.start(|context| async move {
            // Initialize test
            let start_real = SystemTime::now();
            let start_sim = context.current();
            let (first_tx, first_rx) = oneshot::channel();
            let (second_tx, second_rx) = oneshot::channel();
            let (results_tx, mut results_rx) = mpsc::channel(2);

            // Create a thread that waits for 1 second
            let first_wait = Duration::from_secs(1);
            std::thread::spawn(move || {
                std::thread::sleep(first_wait);
                first_tx.send(()).unwrap();
            });

            // Create a thread
            std::thread::spawn(move || {
                std::thread::sleep(Duration::ZERO);
                second_tx.send(()).unwrap();
            });

            // Wait for a delay sampled before the external send occurs
            let first = context.child("sample_before_send").spawn({
                let results_tx = results_tx.clone();
                move |context| async move {
                    first_rx.pace(&context, Duration::ZERO).await.unwrap();
                    let elapsed_real = SystemTime::now().duration_since(start_real).unwrap();
                    assert!(elapsed_real > first_wait);
                    let elapsed_sim = context.current().duration_since(start_sim).unwrap();
                    assert!(elapsed_sim < first_wait);
                    results_tx.send(1).await.unwrap();
                }
            });

            // Wait for a delay sampled after the external send occurs
            let second = context
                .child("sample_after_send")
                .spawn(move |context| async move {
                    second_rx.pace(&context, first_wait).await.unwrap();
                    let elapsed_real = SystemTime::now().duration_since(start_real).unwrap();
                    assert!(elapsed_real >= first_wait);
                    let elapsed_sim = context.current().duration_since(start_sim).unwrap();
                    assert!(elapsed_sim >= first_wait);
                    results_tx.send(2).await.unwrap();
                });

            // Wait for both tasks to complete
            second.await.unwrap();
            first.await.unwrap();

            // Ensure order is correct
            let mut results = Vec::new();
            for _ in 0..2 {
                results.push(results_rx.recv().await.unwrap());
            }
            assert_eq!(results, vec![1, 2]);
        });
    }

    #[cfg(not(feature = "external"))]
    #[test]
    fn test_simulated_skip() {
        // Initialize runtime
        let executor = deterministic::Runner::default();

        // Start runtime
        executor.start(|context| async move {
            context.sleep(Duration::from_secs(1)).await;

            // Check if we skipped
            let metrics = context.encode();
            let iterations = metrics
                .lines()
                .find_map(|line| {
                    line.strip_prefix("runtime_iterations_total ")
                        .and_then(|value| value.trim().parse::<u64>().ok())
                })
                .expect("missing runtime_iterations_total metric");
            assert!(iterations < 10);
        });
    }

    #[cfg(feature = "external")]
    #[test]
    fn test_realtime_no_skip() {
        // Initialize runtime
        let executor = deterministic::Runner::default();

        // Start runtime
        executor.start(|context| async move {
            context.sleep(Duration::from_secs(1)).await;

            // Check if we skipped
            let metrics = context.encode();
            let iterations = metrics
                .lines()
                .find_map(|line| {
                    line.strip_prefix("runtime_iterations_total ")
                        .and_then(|value| value.trim().parse::<u64>().ok())
                })
                .expect("missing runtime_iterations_total metric");
            assert!(iterations > 500);
        });
    }

    #[test]
    #[should_panic(expected = "label must start with [a-zA-Z]")]
    fn test_metrics_label_empty() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let _ = context.child("");
        });
    }

    #[test]
    #[should_panic(expected = "label must start with [a-zA-Z]")]
    fn test_metrics_label_invalid_first_char() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let _ = context.child("1invalid");
        });
    }

    #[test]
    #[should_panic(expected = "label must only contain [a-zA-Z0-9_]")]
    fn test_metrics_label_invalid_char() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let _ = context.child("invalid-label");
        });
    }

    #[test]
    #[should_panic(expected = "using runtime label is not allowed")]
    fn test_metrics_label_reserved_prefix() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let _ = context.child(METRICS_PREFIX);
        });
    }

    #[test]
    fn test_metrics_duplicate_attribute_overwrites() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let context = context
                .child("test")
                .with_attribute("epoch", "old")
                .with_attribute("epoch", "new");
            assert_eq!(
                context.name().attributes,
                vec![("epoch".to_string(), "new".to_string())]
            );
        });
    }

    #[test]
    fn test_storage_fault_extent_write() {
        // Omitting both bytes keeps a simulated fault from allocating a large buffer.
        let cfg = Config::default()
            .with_rng(ScriptedRng::new([u64::MAX; 2]))
            .with_storage_fault_config(FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.5),
                mode: PartialWriteMode::Subset,
            }));
        Runner::new(cfg).start(|context| async move {
            let (blob, _) = context.open("fault_extent", b"blob").await.unwrap();
            assert!(matches!(
                blob.write_at(i64::MAX as u64 - 1, b"xy", WriteOptions::SYNC)
                    .await,
                Err(Error::OffsetOverflow)
            ));
        });
    }

    #[test]
    fn test_storage_fault_extent_resize() {
        // If sampled, pick the smallest partial size (1 byte).
        let cfg = Config::default()
            .with_rng(ScriptedRng::new([0]))
            .with_storage_fault_config(FaultConfig::default().resize(ResizeConfig {
                failure_rate: probability!(1.0),
                partial_rate: probability!(1.0),
            }));
        let header = crate::DEFAULT_BLOB_LAYOUT.data_offset();
        let last = i64::MAX as u64 - header;
        let (results, checkpoint) = Runner::new(cfg).start_and_recover(|context| async move {
            let (blob, _) = context.open("fault_extent", b"blob").await.unwrap();
            [
                blob.resize(last + 1).await,
                blob.resize(i64::MAX as u64).await,
                blob.resize(i64::MAX as u64 + 1).await,
            ]
        });
        Runner::from(checkpoint).start(|context| async move {
            let (_, size) = context.open("fault_extent", b"blob").await.unwrap();
            assert_eq!(size, 0, "an invalid resize must leave no crash outcome");
        });
        for result in results {
            assert!(matches!(result, Err(Error::OffsetOverflow)), "{result:?}");
        }
    }

    #[rstest::rstest]
    fn test_storage_fault_extent_read(#[values(false, true)] buffered: bool) {
        let cfg = Config::default()
            .with_storage_fault_config(FaultConfig::default().read(probability!(1.0)));
        Runner::new(cfg).start(|context| async move {
            let (blob, _) = context.open("fault_extent", b"blob").await.unwrap();
            let read = async |offset| {
                if buffered {
                    blob.read_at_buf(
                        offset,
                        1,
                        crate::IoBufMut::with_capacity(1),
                        ReadOptions::default(),
                    )
                    .await
                } else {
                    blob.read_at(offset, 1, ReadOptions::default()).await
                }
            };

            // A read ending at the blob's largest file offset draws a fault. One ending past it
            // fails with OffsetOverflow, including inside the header window below i64::MAX.
            let header = crate::DEFAULT_BLOB_LAYOUT.data_offset();
            let last = i64::MAX as u64 - header;
            assert!(matches!(read(last - 1).await, Err(Error::Io(_))));
            assert!(matches!(read(last).await, Err(Error::OffsetOverflow)));
            assert!(matches!(
                read(i64::MAX as u64 - 1).await,
                Err(Error::OffsetOverflow)
            ));
            assert!(matches!(
                read(i64::MAX as u64).await,
                Err(Error::OffsetOverflow)
            ));
            if !buffered {
                assert!(matches!(
                    blob.read_at(0, usize::MAX, ReadOptions::default()).await,
                    Err(Error::OffsetOverflow)
                ));
            }
        });
    }

    #[test]
    #[should_panic(expected = "read length exceeds buffer capacity")]
    fn test_storage_fault_extent_read_buf_capacity() {
        let cfg = Config::default()
            .with_storage_fault_config(FaultConfig::default().read(probability!(1.0)));
        Runner::new(cfg).start(|context| async move {
            let (blob, _) = context.open("fault_extent", b"blob").await.unwrap();
            let _ = blob
                .read_at_buf(
                    0,
                    2,
                    crate::IoBufMut::with_capacity(1),
                    ReadOptions::default(),
                )
                .await;
        });
    }

    #[test]
    fn test_storage_fault_injection_and_recovery() {
        // Phase 1: Run with 100% sync failure rate
        let cfg = deterministic::Config::default().with_storage_fault_config(FaultConfig {
            sync_rate: Some(probability!(1.0)),
            ..Default::default()
        });

        let (result, checkpoint) =
            deterministic::Runner::new(cfg).start_and_recover(|ctx| async move {
                let (blob, _) = ctx.open("test_fault", b"blob").await.unwrap();
                blob.write_at(0, b"data".to_vec(), WriteOptions::default())
                    .await
                    .unwrap();
                blob.sync().await // This should fail due to fault injection
            });

        // Verify sync failed
        assert!(result.is_err());

        // Phase 2: Recover and disable faults explicitly
        deterministic::Runner::from(checkpoint).start(|ctx| async move {
            // Explicitly disable faults for recovery verification
            ctx.storage().set_config(FaultConfig::default());

            // Data was not synced, so blob should be empty (unsynced writes are lost)
            let (blob, len) = ctx.open("test_fault", b"blob").await.unwrap();
            assert_eq!(len, 0, "unsynced data should be lost after recovery");

            // Now we can write and sync successfully
            blob.write_at(0, b"recovered".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync()
                .await
                .expect("sync should succeed with faults disabled");

            // Verify data persisted
            let read_buf = blob.read_at(0, 9, ReadOptions::default()).await.unwrap();
            assert_eq!(read_buf.coalesce(), b"recovered");
        });
    }

    #[test]
    fn test_storage_fault_dynamic_config() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let (blob, _) = ctx.open("test_dynamic", b"blob").await.unwrap();

            // Without faults, the first sync succeeds.
            blob.write_at(0, b"initial".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.expect("initial sync should succeed");

            // Enable sync failures on the already open blob.
            let oracle = ctx.storage();
            oracle.set_sync_rate(Some(probability!(1.0)));
            blob.write_at(0, b"updated".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            let result = blob.sync().await;
            assert!(result.is_err(), "sync should fail with faults enabled");

            // Clear only the sync failure rate.
            oracle.set_sync_rate(None);
            blob.sync()
                .await
                .expect("sync should succeed with faults disabled");
        });
    }

    #[test]
    #[should_panic(expected = "storage reorder rate must be less than one")]
    fn test_invalid_reorder_rate_at_startup() {
        Config::default().with_storage_fault_config(FaultConfig {
            reorder_rate: probability!(1.0),
            ..Default::default()
        });
    }

    #[rstest::rstest]
    #[case::rate(false)]
    #[case::config(true)]
    fn test_invalid_reorder_rate_on_live_and_retired_oracles(#[case] whole: bool) {
        Runner::default().orchestrate(|world| async move {
            // A rejected edit must leave the live policy intact.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let oracle = host.context().storage();
            oracle.set_reorder_rate(probability!(0.25));
            let install = || {
                if whole {
                    oracle.set_config(FaultConfig {
                        reorder_rate: probability!(1.0),
                        ..Default::default()
                    });
                } else {
                    oracle.set_reorder_rate(probability!(1.0));
                }
            };
            assert!(catch_unwind(AssertUnwindSafe(install)).is_err());
            assert_eq!(oracle.config().reorder_rate, probability!(0.25));

            // A retired oracle ignores all edits, including invalid ones.
            let next = host.restart();
            install();
            assert_eq!(oracle.config().reorder_rate, probability!(0.25));
            assert_eq!(next.storage().config().reorder_rate, probability!(0.25));
        });
    }

    /// The controller can crash the host directly from the notification, even
    /// for an operation that needed the namespace or mutation lock.
    #[rstest::rstest]
    fn test_park_on_fault(
        #[values("open", "remove", "scan", "read", "read_buf", "write", "resize")] op: &str,
    ) {
        struct Controller(Host, Weak<[u8]>);
        impl ArcWake for Controller {
            fn wake_by_ref(this: &Arc<Self>) {
                assert!(this.1.upgrade().is_none(), "write buffer still held");
                this.0.crash();
            }
        }

        let config = Config::default().with_rng(ScriptedRng::new([0]));
        Runner::new(config).orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let ctx = host.context();
            let (blob, _) = ctx.open("p", b"key").await.unwrap();

            // The next operation settles this write. Its buffer must be released
            // before the controller wakes, even on a failed reopen or removal.
            let (other, _) = ctx.open("p", b"other").await.unwrap();
            let bytes: Arc<[u8]> = Arc::from(&b"x"[..]);
            let owner = Arc::downgrade(&bytes);
            let write = other.write_at(0, Bytes::from_owner(bytes), WriteOptions::default());
            assert!(write.now_or_never().is_none());
            drop(other);
            assert!(owner.upgrade().is_some());

            let storage = ctx.storage();
            let mut failed = storage.park_on_fault();
            let wake = waker(Arc::new(Controller(host, owner)));
            assert!(
                failed
                    .poll_unpin(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );

            let always = probability!(1.0);
            storage.set_config(
                FaultConfig::in_call_order()
                    .open(always)
                    .remove(always)
                    .scan(always)
                    .read(always)
                    .write(WriteConfig {
                        failure_rate: always,
                        retention_rate: probability!(0.0),
                        mode: PartialWriteMode::Prefix,
                    })
                    .resize(ResizeConfig {
                        failure_rate: always,
                        partial_rate: probability!(0.0),
                    }),
            );
            let read = ReadOptions::default();
            let parked = match op {
                "open" => ctx.open("p", b"other").now_or_never().is_none(),
                "remove" => ctx.remove("p", Some(b"key")).now_or_never().is_none(),
                "scan" => ctx.scan("p").now_or_never().is_none(),
                "read" => blob.read_at(0, 1, read).now_or_never().is_none(),
                "read_buf" => blob
                    .read_at_buf(0, 1, vec![0u8], read)
                    .now_or_never()
                    .is_none(),
                "write" => blob
                    .write_at(0, b"x", WriteOptions::SYNC)
                    .now_or_never()
                    .is_none(),
                "resize" => blob.resize(1).now_or_never().is_none(),
                _ => unreachable!(),
            };
            assert!(parked);
            assert_eq!(failed.try_recv(), Ok(()));
            assert!(matches!(ctx.scan("p").await, Err(Error::Closed)));
        });
    }

    #[test]
    fn test_only_injected_faults_park() {
        Runner::default().start(|ctx| async move {
            let storage = ctx.storage();
            let mut failed = storage.park_on_fault();
            storage.set_open_rate(Some(probability!(1.0)));

            // An invalid name produces the same public error variant as a fault.
            assert!(matches!(
                ctx.open("p", b"").now_or_never(),
                Some(Err(Error::Io(_)))
            ));
            assert_eq!(failed.try_recv(), Err(oneshot::error::TryRecvError::Empty));
            assert!(ctx.open("p", b"a").now_or_never().is_none());
            assert_eq!(failed.try_recv(), Ok(()));
            assert!(ctx.open("p", b"b").now_or_never().is_none());

            storage.set_open_rate(None);
            ctx.open("p", b"a").await.unwrap();
        });
    }

    /// Each durability path stops before the caller sees the injected error.
    /// The crash preserves the synced prefix and applies the configured tail retention.
    #[rstest::rstest]
    #[case::sync("sync")]
    #[case::start_sync("start_sync")]
    #[case::write("write")]
    fn test_fault_during_sync(
        #[case] operation: &'static str,
        #[values(true, false)] reorder: bool,
        #[values(true, false)] retain: bool,
    ) {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let ctx = host.context();
            let oracle = ctx.storage();
            if !reorder {
                oracle.set_config(FaultConfig::in_call_order());
            }
            let (blob, _) = ctx.open("p", b"key").await.unwrap();
            blob.write_at(0, b"a", WriteOptions::SYNC).await.unwrap();
            let failed = oracle.park_on_fault();
            oracle.set_write_faults(Some(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: if retain {
                    probability!(1.0)
                } else {
                    probability!(0.0)
                },
                mode: PartialWriteMode::Prefix,
            }));
            oracle.set_sync_rate(Some(probability!(1.0)));

            let task = ctx.child("victim").spawn(move |_| async move {
                if operation == "write" {
                    blob.write_at(1, b"b", WriteOptions::SYNC).await.unwrap();
                } else {
                    blob.write_at(1, b"b", WriteOptions::default())
                        .await
                        .unwrap();
                    if operation == "sync" {
                        blob.sync().await.unwrap();
                    } else {
                        let _handle = blob.start_sync().await;
                    }
                }
                panic!("the failed operation returned");
            });
            failed.await.unwrap();
            host.crash();
            assert!(matches!(task.await, Err(Error::Closed)));

            let restarted = host.restart();
            let (blob, len) = restarted.open("p", b"key").await.unwrap();
            let expected = if retain { &b"ab"[..] } else { &b"a"[..] };
            assert_eq!(len, expected.len() as u64);
            let data = blob
                .read_at(0, expected.len(), ReadOptions::default())
                .await
                .unwrap();
            assert_eq!(data.coalesce(), expected);
            // A restart inherits the fault policy but restores normal error reporting.
            assert!(matches!(blob.sync().await, Err(Error::Io(_))));
        });
    }

    /// Another operation can settle a mutation. Only the mutation's own
    /// caller can trigger the notification, even after fault rates change.
    #[rstest::rstest]
    fn test_deferred_fault(
        #[values("write", "sync", "resize")] op: &str,
        #[values(false, true)] cancelled: bool,
    ) {
        let config = Config::default().with_rng(ScriptedRng::new([0]));
        Runner::new(config).start(|ctx| async move {
            let oracle = ctx.storage();
            let (blob, _) = ctx.open("p", b"key").await.unwrap();
            let mut failed = oracle.park_on_fault();
            let always = probability!(1.0);
            oracle.set_resize_faults(Some(ResizeConfig {
                failure_rate: always,
                partial_rate: probability!(0.0),
            }));
            if op == "write" {
                oracle.set_write_faults(Some(WriteConfig {
                    failure_rate: always,
                    retention_rate: probability!(0.0),
                    mode: PartialWriteMode::Prefix,
                }));
            } else {
                oracle.set_sync_rate(Some(always));
            }
            let mut mutation = Box::pin(async {
                if op == "resize" {
                    blob.resize(1).await
                } else {
                    blob.write_at(0, b"a", WriteOptions::SYNC).await
                }
            });
            assert!(mutation.as_mut().now_or_never().is_none());
            let caller = (!cancelled).then_some(mutation);

            oracle.set_config(FaultConfig::in_call_order());
            ctx.scan("p").await.unwrap();
            if op == "sync" {
                let data = blob.read_at(0, 1, ReadOptions::default()).await.unwrap();
                assert_eq!(data.coalesce(), b"a"[..]);
            }
            assert_eq!(failed.try_recv(), Err(oneshot::error::TryRecvError::Empty));
            if let Some(caller) = caller {
                assert!(caller.now_or_never().is_none());
                assert_eq!(failed.try_recv(), Ok(()));
            }
        });
    }

    #[test]
    fn test_storage_oracle_tracks_one_incarnation() {
        Runner::default().orchestrate(|world| async move {
            // Clones edit the same policy without changing a previous snapshot.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let ctx = host.context();
            let oracle = ctx.storage();
            oracle.set_config(FaultConfig::in_call_order());
            let snapshot = oracle.config();
            let other = oracle.clone();
            other.set_scan_rate(Some(probability!(1.0)));
            assert_eq!(snapshot.scan_rate, None);
            assert_eq!(oracle.config().reorder_rate, probability!(0.0));
            assert!(matches!(ctx.scan("p").await, Err(Error::Io(_))));

            // The restarted host inherits the last live policy, then changes independently.
            let next = host.restart();
            other.set_scan_rate(None);
            assert!(matches!(next.scan("p").await, Err(Error::Io(_))));
            next.storage().set_scan_rate(None);
            next.open("p", b"key").await.unwrap();
            assert_eq!(next.scan("p").await.unwrap(), [b"key"]);
            assert_eq!(oracle.config().scan_rate, Some(probability!(1.0)));
        });
    }

    #[test]
    fn test_storage_fault_determinism() {
        // Run the same sequence twice with the same seed
        fn run_with_seed(seed: u64) -> Vec<bool> {
            let cfg = deterministic::Config::default()
                .with_seed(seed)
                .with_storage_fault_config(FaultConfig {
                    open_rate: Some(probability!(0.5)),
                    ..Default::default()
                });

            let runner = deterministic::Runner::new(cfg);
            runner.start(|ctx| async move {
                let mut results = Vec::new();
                for i in 0..20 {
                    let name = format!("blob{i}");
                    let result = ctx.open("test_determinism", name.as_bytes()).await;
                    results.push(result.is_ok());
                }
                results
            })
        }

        let results1 = run_with_seed(12345);
        let results2 = run_with_seed(12345);
        assert_eq!(
            results1, results2,
            "same seed should produce same failure pattern"
        );

        let results3 = run_with_seed(99999);
        assert_ne!(
            results1, results3,
            "different seeds should produce different patterns"
        );
    }

    #[test]
    fn test_storage_fault_determinism_multi_task() {
        // Run the same multi-task sequence twice with the same seed.
        // This tests that task shuffling + fault decisions interleave deterministically.
        fn run_with_seed(seed: u64) -> Vec<u32> {
            let cfg = deterministic::Config::default()
                .with_seed(seed)
                .with_storage_fault_config(FaultConfig {
                    open_rate: Some(probability!(0.5)),
                    write_rate: Some(WriteConfig {
                        failure_rate: probability!(0.3),
                        retention_rate: probability!(0.0),
                        mode: PartialWriteMode::Prefix,
                    }),
                    sync_rate: Some(probability!(0.2)),
                    ..Default::default()
                });

            let runner = deterministic::Runner::new(cfg);
            runner.start(|ctx| async move {
                // Spawn multiple tasks that do storage operations
                let mut handles = Vec::new();
                for i in 0..5 {
                    let ctx = ctx.child("task");
                    handles.push(ctx.spawn(move |ctx| async move {
                        let mut successes = 0u32;
                        for j in 0..4 {
                            let name = format!("task{i}_blob{j}");
                            if let Ok((blob, _)) = ctx.open("partition", name.as_bytes()).await {
                                successes += 1;
                                if blob
                                    .write_at(0, b"data".to_vec(), WriteOptions::default())
                                    .await
                                    .is_ok()
                                {
                                    successes += 1;
                                }
                                if blob.sync().await.is_ok() {
                                    successes += 1;
                                }
                            }
                        }
                        successes
                    }));
                }

                // Collect results from all tasks
                let mut results = Vec::new();
                for handle in handles {
                    results.push(handle.await.unwrap());
                }
                results
            })
        }

        let results1 = run_with_seed(42);
        let results2 = run_with_seed(42);
        assert_eq!(
            results1, results2,
            "same seed should produce same multi-task pattern"
        );

        let results3 = run_with_seed(99999);
        assert_ne!(
            results1, results3,
            "different seeds should produce different patterns"
        );
    }

    #[test]
    fn test_resolver() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Register DNS mappings
            let ip1: IpAddr = "192.168.1.1".parse().unwrap();
            let ip2: IpAddr = "192.168.1.2".parse().unwrap();
            context.resolver_register("example.com", Some(vec![ip1, ip2]));

            // Resolve registered hostname
            let addrs = context.resolve("example.com").await.unwrap();
            assert_eq!(addrs, vec![ip1, ip2]);

            // Resolve unregistered hostname
            let result = context.resolve("unknown.com").await;
            assert!(matches!(result, Err(Error::ResolveFailed(_))));

            // Remove mapping
            context.resolver_register("example.com", None);
            let result = context.resolve("example.com").await;
            assert!(matches!(result, Err(Error::ResolveFailed(_))));
        });
    }

    /// A strategy with parallelism greater than one must behave as configured under the
    /// deterministic runtime even though no worker threads exist.
    #[test]
    fn test_parallel_strategy_spawn_completes() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pool = context.child("pool").strategy(NZUsize!(2));
            let strategy = Explorer::parallel(&pool);

            let output = strategy
                .spawn(2, |strategy| strategy.map_collect_vec(0..2, |i| i + 1))
                .await;

            assert_eq!(output, vec![1, 2]);
        });
    }

    /// Strategies share the pool registered with the executor thread, but each request must
    /// retain its own planning parallelism and execute work. This covers multiple strategies
    /// within one runner and a later runner on the same thread.
    #[test]
    fn test_strategies_reuse_pool_across_runners() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let first = context.child("pool_a").strategy(NZUsize!(1));
            assert_eq!(first.run(2, || "serial", || "parallel"), "serial");
            let output = first
                .spawn(2, |strategy| strategy.map_collect_vec(0..2, |i| i + 1))
                .now_or_never()
                .expect("single-threaded pool should run spawned work inline");
            assert_eq!(output, vec![1, 2]);

            let pool_b = context.child("pool_b").strategy(NZUsize!(3));
            let second = Explorer::parallel(&pool_b);
            assert_eq!(second.run(2, || "serial", || "parallel"), "parallel");
            let output = second
                .spawn(3, |strategy| strategy.map_collect_vec(0..3, |i| i + 1))
                .now_or_never()
                .expect("single-threaded pool should run spawned work inline");
            assert_eq!(output, vec![1, 2, 3]);
        });

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pool_c = context.child("pool_c").strategy(NZUsize!(4));
            let third = Explorer::parallel(&pool_c);
            assert_eq!(third.run(2, || "serial", || "parallel"), "parallel");
            let output = third
                .spawn(4, |strategy| strategy.map_collect_vec(0..4, |i| i + 1))
                .now_or_never()
                .expect("single-threaded pool should run spawned work inline");
            assert_eq!(output, vec![1, 2, 3, 4]);
        });
    }

    /// Tasks may suspend while a pool exists: pools have no worker tasks for the executor
    /// to poll (a polled rayon worker loop would block or abort the runtime), so suspension
    /// must leave the pool usable.
    #[test]
    fn test_pool_survives_suspension() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pool = context.child("pool").strategy(NZUsize!(2));
            let strategy = Explorer::parallel(&pool);
            context.sleep(Duration::from_millis(10)).await;

            let output = strategy
                .spawn(2, |strategy| strategy.map_collect_vec(0..2, |i| i + 1))
                .await;
            assert_eq!(output, vec![1, 2]);

            context.sleep(Duration::from_millis(10)).await;
            let sum = strategy.fold(0..100u64, || 0u64, |acc, i| acc + i, |a, b| a + b);
            assert_eq!(sum, 4950);
        });
    }

    /// The root future is polled through `dyn Future` without `Send` or `'static` bounds,
    /// and its output type may carry a lifetime. This root borrows stack data, captures an
    /// `Rc`, and returns a borrowed `&str`. Adding either bound stops this test compiling.
    #[test]
    fn test_borrowed_non_send_root() {
        // Borrow stack data and an Rc for the root to capture
        let value = String::from("borrowed output");
        let calls = Rc::new(Cell::new(0));
        let value = &value;
        let calls = &calls;

        // Sleep once so the root returns Pending and is polled again before it completes,
        // then record the run and return the borrowed output
        let run = |context: Context| async move {
            context.sleep(Duration::from_millis(1)).await;
            calls.set(calls.get() + 1);
            value.as_str()
        };

        // Run the root to completion and check that the output and side effect reached the caller
        let (output, checkpoint) = Runner::default().start_and_recover(run);
        assert_eq!(output, value.as_str());
        assert_eq!(calls.get(), 1);

        // The closure captures only shared references, so the same root runs again through
        // start on the recovered runtime
        let output = Runner::from(checkpoint).start(run);
        assert_eq!(output, value.as_str());
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn test_multihead_loopback_is_an_ordinary_host() {
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let peer = IpAddr::from([10, 0, 0, 1]);

        // A fresh world has no implicit host, even after checkpointing.
        let ((), empty) = Runner::default().orchestrate_and_recover(|world| async move {
            assert!(world.hosts().is_empty());
        });
        assert!(empty.hosts().is_empty());

        // Stop every participant while the controller advances time and changes topology.
        let ((), saved) = Runner::from(empty).orchestrate_and_recover(|world| async move {
            let a = world.host(local);
            let b = world.host(peer);
            let ctx = a.context();
            let (blob, _) = ctx.open("state", b"key").await.unwrap();
            blob.write_at(0, b"saved", WriteOptions::SYNC)
                .await
                .unwrap();
            let addr = SocketAddr::new(local, 8080);
            let old = ctx.bind(addr).await.unwrap();
            a.crash();
            b.crash();
            world.sleep(Duration::from_secs(1)).await;
            world.network().partition(local, peer);

            // Old handles cannot disturb a fresh bind at the same address.
            let remote = b.restart();
            let mut listener = a.restart().bind(addr).await.unwrap();
            drop(old);
            assert!(remote.dial(addr).await.is_err());
            world.network().heal(local, peer);
            let _client = remote.dial(addr).await.unwrap();
            listener.accept().await.unwrap();
            a.crash();
        });
        assert_eq!(saved.hosts(), vec![peer, local]);

        // Activate loopback first after recovery and crash it again.
        Runner::from(saved).orchestrate(|world| async move {
            let a = world.host(local);
            assert_eq!(a.logical_blob("state", b"key").unwrap(), b"saved");
            a.crash();
            let b = world.host(peer);
            let addr = SocketAddr::new(local, 8080);
            let mut listener = a.restart().bind(addr).await.unwrap();
            let _client = b.context().dial(addr).await.unwrap();
            listener.accept().await.unwrap();
        });
    }

    #[rstest::rstest]
    #[case::task(false)]
    #[case::storage(true)]
    fn test_single_teardown_keeps_rng_live_during_cleanup(#[case] stored: bool) {
        struct Cleanup(Context);

        impl AsRef<[u8]> for Cleanup {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        impl Drop for Cleanup {
            fn drop(&mut self) {
                assert_eq!(self.0.next_u64(), 17);
            }
        }

        // Task cancellation and crash replay can both release context owners.
        let cfg = Config::default()
            .with_rng(ScriptedRng::new([17, 29]))
            .with_storage_fault_config(FaultConfig::in_call_order().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }));
        let (audit, checkpoint) = Runner::new(cfg).start_and_recover(|context| async move {
            let audit = context.auditor();
            if stored {
                let (blob, _) = context.open("p", b"key").await.unwrap();
                blob.write_at(
                    0,
                    Bytes::from_owner(Cleanup(context)),
                    WriteOptions::default(),
                )
                .await
                .unwrap();
            } else {
                let (ready, parked) = oneshot::channel();
                let _task = context.child("worker").spawn(move |child| async move {
                    let _cleanup = Cleanup(child);
                    ready.send(()).unwrap();
                    pending::<()>().await;
                });
                parked.await.unwrap();
            }
            audit
        });

        // The checkpoint includes the destructor's draw in both the digest and the sequence.
        assert_eq!(checkpoint.auditor().state(), audit.state());
        Runner::from(checkpoint).start(|mut context| async move {
            assert_eq!(context.next_u64(), 29);
        });
    }

    #[rstest::rstest]
    #[case::task(false)]
    #[case::storage(true)]
    fn test_single_teardown_can_drop_a_sibling_shutdown_waiter(#[case] stored: bool) {
        struct Owner {
            _first: Signal,
            _second: Arc<Mutex<Option<Signal>>>,
        }
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        struct Release(Weak<Mutex<Option<Signal>>>);

        impl ArcWake for Release {
            fn wake_by_ref(this: &Arc<Self>) {
                if let Some(slot) = this.0.upgrade() {
                    let sibling = slot.lock().take();
                    drop(sibling);
                }
            }
        }

        let faults = FaultConfig::in_call_order().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        });
        Runner::new(Config::default().with_storage_fault_config(faults)).start(|ctx| async move {
            let (ready, parked) = oneshot::channel();
            let _task = ctx.child("waiter").spawn(move |child| async move {
                // A notification can drop another subscription to the same signal.
                let slot = Arc::new(Mutex::new(None));
                let mut first = child.stopped();
                let mut second = first.clone();
                let wake = waker(Arc::new(Release(Arc::downgrade(&slot))));
                assert!(
                    first
                        .poll_unpin(&mut task::Context::from_waker(&wake))
                        .is_pending()
                );
                assert!(
                    second
                        .poll_unpin(&mut task::Context::from_waker(
                            futures::task::noop_waker_ref()
                        ))
                        .is_pending()
                );
                *slot.lock() = Some(second);

                // Unsynced write evidence can retain both subscriptions past task cancellation.
                if stored {
                    let bytes = Bytes::from_owner(Owner {
                        _first: first,
                        _second: slot,
                    });
                    let (blob, _) = child.open("partition", b"key").await.unwrap();
                    blob.write_at(0, IoBuf::from(bytes), WriteOptions::default())
                        .await
                        .unwrap();
                }
                ready.send(()).unwrap();
                pending::<()>().await;
            });
            parked.await.unwrap();
        });
    }

    #[test]
    fn test_multihead_crash_excludes_queued_open() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let first = host.context();
            let second = host.context();
            let (blob, _) = first.open("p", b"key").await.unwrap();
            blob.write_at(0, b"saved", WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);

            // Hold the namespace lock while opening another file. The queued caller
            // must check revocation after it acquires the lock.
            let (entered, entering) = std::sync::mpsc::channel();
            let (release, released) = std::sync::mpsc::channel();
            let (queued, waiting) = std::sync::mpsc::channel();
            let revoked = first.host.revoked.clone();
            std::thread::scope(|scope| {
                first.host.opens.pause_namespace(entered, released);
                scope.spawn(move || {
                    first.open("p", b"other").now_or_never().unwrap().unwrap();
                });
                entering.recv().unwrap();
                second.host.opens.watch_registry(queued);
                let open = scope.spawn(move || second.open("p", b"key").now_or_never().unwrap());
                assert!(waiting.recv().unwrap());

                // Let the first open finish only after the crash has revoked both callers.
                scope.spawn(move || {
                    while !revoked.is_set() {
                        std::thread::yield_now();
                    }
                    release.send(()).unwrap();
                });
                host.crash();
                assert!(matches!(open.join().unwrap(), Err(Error::Closed)));
            });
            assert_eq!(host.logical_blob("p", b"key").unwrap(), b"saved");
        });
    }

    #[rstest::rstest]
    #[case::deferred(FaultConfig::default())]
    #[case::immediate(FaultConfig::in_call_order())]
    fn test_multihead_crash_before_fault_selection(#[case] faults: FaultConfig) {
        let config = Config::default()
            .with_rng(ScriptedRng::new([0, u64::MAX, 17]))
            .with_storage_fault_config(faults.resize(ResizeConfig {
                failure_rate: probability!(0.5),
                partial_rate: probability!(0.0),
            }));

        // A worker can pass the open handle's check and pause just before
        // the fault layer receives its request. Keep that inner handle.
        let (blob, checkpoint) = Runner::new(config).orchestrate_and_recover(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let ctx = host.context();
            let (blob, _) = ctx
                .host
                .storage
                .inner()
                .inner()
                .open("p", b"key")
                .await
                .unwrap();
            host.crash();
            blob
        });

        // A request that reaches the fault layer after revocation must fail immediately.
        let result = blob.resize(1).now_or_never();
        assert!(matches!(result, Some(Err(Error::Closed))));

        // Neither admission nor reordering may consume the recovered RNG.
        Runner::from(checkpoint).orchestrate(|mut world| async move {
            assert_eq!(world.next_u64(), 0);
        });
    }

    #[test]
    fn test_multihead_crash_during_resize_span() {
        struct CrashOnResize(Mutex<Option<Host>>);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CrashOnResize {
            fn on_new_span(
                &self,
                span: &tracing::span::Attributes<'_>,
                _: &tracing::span::Id,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if span.metadata().name() == "runtime.storage.blob.resize" {
                    let host = self.0.lock().take();
                    if let Some(host) = host {
                        host.crash();
                    }
                }
            }
        }

        // The span can revoke the blob before the fault model accepts the resize.
        let runner = Runner::new(Config::default().with_rng(ScriptedRng::new([0, 17])));
        let (_, checkpoint) = runner.orchestrate_and_recover(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let (blob, _) = host.context().open("partition", b"key").await.unwrap();
            let subscriber =
                tracing_subscriber::registry().with(CrashOnResize(Mutex::new(Some(host))));
            let result =
                tracing::subscriber::with_default(subscriber, || blob.resize(1).now_or_never());
            assert!(matches!(result, Some(Err(Error::Closed))));
        });

        // A deferred resize on the dead host would have consumed the first draw.
        Runner::from(checkpoint).orchestrate(|mut world| async move {
            assert_eq!(world.next_u64(), 0);
        });
    }

    async fn exhaust_budget() {
        while tokio::task::coop::has_budget_remaining() {
            tokio::task::coop::consume_budget().await;
        }
    }

    #[tokio::test]
    async fn test_multihead_sync_survives_crash_before_handle_poll() {
        let faults = FaultConfig::in_call_order().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        });
        let runner = Runner::new(Config::default().with_storage_fault_config(faults));
        let (sync, saved) = runner.orchestrate(|world| async move {
            // Only the first write leaves evidence eligible for crash replay.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let ctx = host.context();
            let (blob, _) = ctx.open("p", b"key").await.unwrap();
            blob.write_at(0, b"A", WriteOptions::default())
                .await
                .unwrap();
            ctx.storage().set_write_faults(None);
            blob.write_at(0, b"B", WriteOptions::default())
                .await
                .unwrap();

            // A completed sync must retire A even if the calling task has to yield
            // before it can observe the result.
            exhaust_budget().await;
            let sync = blob.start_sync().await;
            host.crash();
            (sync, host.logical_blob("p", b"key").unwrap())
        });

        sync.await.unwrap();
        assert_eq!(saved, b"B");
    }

    #[tokio::test]
    async fn test_multihead_shutdown_after_publication_without_budget() {
        // Finish notification before the listener has ever been polled.
        let mut signal = Runner::default().orchestrate(|world| {
            let ctx = world.host(Ipv4Addr::LOCALHOST.into()).context();
            let signal = ctx.stopped();
            assert!(ctx.stop(7, None).now_or_never().is_none());
            ready(signal)
        });

        // A pending poll needs another wake even though no further stop can occur.
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let wake = waker(wakes.clone());
        exhaust_budget().await;
        let observed = match signal.poll_unpin(&mut task::Context::from_waker(&wake)) {
            Poll::Ready(value) => value,
            Poll::Pending => {
                tokio::task::yield_now().await;
                assert_ne!(wakes.0.load(Ordering::Relaxed), 0);
                signal.await
            }
        };
        assert_eq!(observed.unwrap(), 7);
    }

    thread_local! {
        static BEFORE_LOCK: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
    }

    pub(super) fn before_lock() {
        if let Some(pause) = BEFORE_LOCK.take() {
            pause();
        }
    }

    #[test]
    fn test_multihead_restart_excludes_queued_draw() {
        let config = Config::default().with_rng(ScriptedRng::new([17, 29, 41]));
        Runner::new(config).orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let mut old = host.context();

            std::thread::scope(|scope| {
                // Pause the worker just before it acquires the shared random source.
                let (entered, entering) = std::sync::mpsc::channel();
                let (release, released) = std::sync::mpsc::channel();
                let worker = scope.spawn(move || {
                    BEFORE_LOCK.set(Some(Box::new(move || {
                        entered.send(()).unwrap();
                        released.recv().unwrap();
                    })));
                    old.next_u64()
                });
                entering.recv().unwrap();

                // Once the replacement has drawn 17, the queued caller cannot
                // have drawn before the crash. The next word must still be 29.
                let mut fresh = host.restart();
                let first = fresh.next_u64();
                release.send(()).unwrap();
                let stale = worker.join();
                assert_eq!((first, fresh.next_u64()), (17, 29));
                assert!(stale.is_err());
            });
        });
    }

    #[rstest::rstest]
    #[case::stop(false)]
    #[case::crash(true)]
    fn test_multihead_repeated_stop_does_not_nest_notifications(#[case] crash: bool) {
        struct Observer {
            host: Host,
            crash: bool,
            waking: AtomicBool,
            calls: AtomicUsize,
        }

        impl ArcWake for Observer {
            fn wake_by_ref(this: &Arc<Self>) {
                assert!(!this.waking.swap(true, Ordering::Relaxed));
                this.calls.fetch_add(1, Ordering::Relaxed);
                if this.crash {
                    this.host.crash();
                } else {
                    assert!(this.host.context().stop(2, None).now_or_never().is_none());
                }
                this.waking.store(false, Ordering::Relaxed);
            }
        }

        Runner::default().orchestrate(|world| async move {
            // A listener can repeat the request or crash the host from its wake callback.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let observer = Arc::new(Observer {
                crash,
                host: host.clone(),
                waking: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
            });
            let wake = waker(observer.clone());
            let mut signals = [host.context().stopped(), host.context().stopped()];
            for signal in &mut signals {
                assert!(
                    signal
                        .poll_unpin(&mut task::Context::from_waker(&wake))
                        .is_pending()
                );
            }

            // The first value wins and completion still waits for both receivers.
            let mut stop = Box::pin(host.context().stop(1, None));
            let count = signals.len();
            for signal in signals {
                assert!(stop.as_mut().now_or_never().is_none());
                assert_eq!(signal.await.unwrap(), 1);
            }
            assert_eq!(observer.calls.load(Ordering::Relaxed), count);
            stop.await.unwrap();
        });
    }

    struct CrashOnWake(Host);

    impl ArcWake for CrashOnWake {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.crash();
        }
    }

    #[test]
    fn test_local_crash_between_send_chunks() {
        let config = Config::default().with_send_window_size(NZUsize!(1));
        Runner::new(config).orchestrate(|world| async move {
            // The first byte wakes the peer, which crashes the sender before the second byte.
            let host = world.host(IpAddr::from([10, 0, 0, 1]));
            let peer = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(peer.ip(), 8080);
            let mut listener = peer.bind(addr).await.unwrap();
            let (mut tx, _) = host.context().dial(addr).await.unwrap();
            let (_, _, mut rx) = listener.accept().await.unwrap();
            let wake = waker(Arc::new(CrashOnWake(host)));
            let mut read = Box::pin(rx.recv(1));
            assert!(
                read.as_mut()
                    .poll(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );

            // The same crash closes the local handle and breaks the remote connection.
            assert!(matches!(tx.send(b"ab").await, Err(Error::Closed)));
            assert!(matches!(read.await, Err(Error::RecvFailed)));
        });
    }

    #[test]
    fn test_multihead_stop_observer_can_crash_host() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let ctx = host.context();
            let mut observer = ctx.stopped();
            let wake = waker(Arc::new(CrashOnWake(host.clone())));

            // A crash from the first waker must be able to drop another registered waiter.
            assert!(
                observer
                    .poll_unpin(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );
            let (ready, parked) = oneshot::channel();
            let task = host.context().spawn(move |ctx| async move {
                let stopped = ctx.stopped();
                let _ = ready.send(());
                let _ = stopped.await;
            });
            parked.await.unwrap();

            // The observer keeps the original signal alive across the crash.
            let _ = ctx.stop(42, None).now_or_never();
            assert_eq!(observer.await.unwrap(), 42);
            assert!(task.await.is_err());
            assert!(host.restart().stopped().now_or_never().is_none());
        });
    }

    #[test]
    fn test_multihead_last_signal_can_crash_host() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let last = host.context().stopped();
            let wake = waker(Arc::new(CrashOnWake(host.clone())));
            let mut stop = Box::pin(host.context().stop(7, None));
            assert!(
                stop.as_mut()
                    .poll(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );

            // Park a host task on the same graceful shutdown completion.
            let (ready, parked) = oneshot::channel();
            let task = host.context().spawn(move |ctx| async move {
                let _ = ready.send(());
                ctx.stop(42, None).await
            });
            parked.await.unwrap();

            // Its cancellation drops a registered waiter during the completion callback.
            assert_eq!(last.await.unwrap(), 7);
            assert!(task.await.is_err());
            stop.await.unwrap();
        });
    }

    #[test]
    fn test_multihead_iteration_counter_is_read_only() {
        Runner::default().orchestrate(|world| async move {
            let a = world.host(Ipv4Addr::LOCALHOST.into());
            let b = world.host(IpAddr::from([10, 0, 0, 1]));
            let before = b.context().encode();

            // Duplicate registrations return the original metric only for the same type.
            let alias = catch_unwind(AssertUnwindSafe(|| {
                a.context().register(
                    "runtime_iterations",
                    "Total number of iterations",
                    <raw::Counter>::default(),
                )
            }));
            let _fresh = a.restart();
            if let Ok(counter) = alias {
                counter.inc_by(100);
            }
            assert_eq!(b.context().encode(), before);
        });
    }

    #[cfg(not(feature = "external"))]
    #[test]
    fn test_multihead_crash_ignores_wakes_from_task_destruction() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let (ready, parked) = oneshot::channel();

            // Dropping the first task's sender wakes the second during the crash sweep.
            let (tx, rx) = oneshot::channel::<()>();
            let _first = host.context().spawn(move |_| async move {
                let _tx = tx;
                pending::<()>().await;
            });
            let _second = host.context().spawn(move |_| async move {
                let _ = ready.send(());
                let _ = rx.await;
            });
            parked.await.unwrap();
            host.crash();

            // A stale wake would consume a second 1 ms cycle and miss this deadline.
            let deadline = world.current() + Duration::from_micros(1500);
            world.sleep_until(deadline).await;
            assert_eq!(world.current(), deadline);
        });
    }

    #[test]
    fn test_multihead_fault_settings_freeze_at_revocation() {
        let a = IpAddr::from([10, 0, 0, 1]);
        let b = IpAddr::from([10, 0, 0, 2]);
        let (worker, checkpoint) = Runner::default().orchestrate_and_recover(|world| async move {
            // A removal on the first host must fail, leaving the synced file intact.
            let first = world.host(a).context();
            let second = world.host(b).context();
            let (blob, _) = first.open("p", b"key").await.unwrap();
            blob.write_at(0, b"saved", WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);
            first.storage().set_remove_rate(Some(probability!(1.0)));

            // Pause the removal just after it acquires the namespace. Edit both
            // settings handles only after the controller revokes both hosts.
            //
            // controller   revoke both hosts -> drain first ---------> drain second
            // worker       enter namespace ----> edit -> remove -> release
            let opens = first.host.opens.clone();
            let state = first.host.clone();
            let first_oracle = first.storage();
            let revoked = second.host.revoked.clone();
            let second_oracle = second.storage();
            let (entered, entering) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let storage = state.storage.inner().inner();
                let mut retired = Retired::default();
                opens.replace("p", Some(b"key"), || {
                    entered.send(()).unwrap();
                    while !revoked.is_set() {
                        std::thread::yield_now();
                    }
                    second_oracle.set_open_rate(Some(probability!(1.0)));
                    first_oracle.set_remove_rate(None);
                    storage
                        .remove_retired("p", Some(b"key"), &mut retired)
                        .now_or_never()
                        .unwrap()
                })
            });
            entering.recv().unwrap();
            worker
        });
        let result = worker.join().unwrap();

        // Neither the admitted removal nor a new open may use the stale edits.
        Runner::from(checkpoint).orchestrate(|world| async move {
            assert_eq!(
                world.host(a).logical_blob("p", b"key").as_deref(),
                Some(b"saved".as_slice())
            );
            world.host(b).context().open("p", b"key").await.unwrap();
        });
        assert!(matches!(result, Err(Error::Io(_))));
    }

    #[rstest::rstest]
    #[case::lookup(false)]
    #[case::update(true)]
    fn test_multihead_controller_can_update_dns_during_crash(#[case] update: bool) {
        struct UpdateDns(Host, Arc<std::sync::Barrier>);

        impl ArcWake for UpdateDns {
            fn wake_by_ref(this: &Arc<Self>) {
                this.0.resolver_register("service", Some(vec![this.0.ip()]));
                this.1.wait();
                this.1.wait();
            }
        }

        Runner::default().orchestrate(|world| async move {
            // Install a controller callback between revocation and DNS transfer.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let stale = host.context();
            let old = host.context();
            let peer = world.host(IpAddr::from([10, 0, 0, 1])).context();
            world
                .network()
                .set_default_link(Some(network::Link::new(Duration::from_secs(1))));
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let wake = waker(Arc::new(UpdateDns(host.clone(), barrier.clone())));
            let mut dial = Box::pin(peer.dial(SocketAddr::new(host.ip(), 8080)));
            assert!(
                dial.as_mut()
                    .poll(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );

            // controller   revoke -> update DNS -----> wait ----------> save DNS
            // worker       wait for controller ------> access table --> release
            let (entered, entering) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let start = barrier.clone();
                BEFORE_LOCK.set(Some(Box::new(move || {
                    entered.send(()).unwrap();
                    start.wait();
                })));
                let result = if update {
                    old.resolver_register("service", None);
                    None
                } else {
                    old.resolve("service").now_or_never()
                };
                barrier.wait();
                result
            });
            entering.recv().unwrap();
            host.crash();
            let result = worker.join().unwrap();

            // The retired application cannot read or remove the controller record.
            if !update {
                assert!(matches!(result, Some(Err(Error::Closed))));
            }
            stale.resolver_register("service", None);
            assert_eq!(
                host.restart().resolve("service").await.unwrap(),
                vec![host.ip()]
            );
        });
    }

    #[cfg(not(feature = "external"))]
    #[rstest::rstest]
    #[case::cycle(1)]
    #[case::idle_jump(4)]
    fn test_multihead_clock_dispatches_due_socket_wakes(#[case] millis: u64) {
        let timeout = Duration::from_millis(millis);
        let config = Config::default().with_connect_timeout(Some(NZDuration!(timeout)));
        Runner::new(config).orchestrate(|world| async move {
            // Register a dial whose only source of progress is its deadline.
            let a = world.host(Ipv4Addr::LOCALHOST.into()).context();
            let target = IpAddr::from([10, 0, 0, 2]);
            world
                .network()
                .add_link(
                    a.ip(),
                    target,
                    network::Link::ZERO.with_behavior(network::Behavior::Blackhole),
                )
                .unwrap();
            let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
            let wake = waker(wakes.clone());
            let mut dial = Box::pin(a.dial(SocketAddr::new(target, 8080)));
            assert!(
                dial.as_mut()
                    .poll(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );

            // No worker may take the due wake between publishing time and polling again.
            let executor = world.executor();
            let deadline = world.current() + timeout;
            let current = executor.advance_time().unwrap();
            if current < deadline {
                executor.skip_idle_time(current).unwrap();
            }
            assert_eq!(world.current(), deadline);
            assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
            assert!(matches!(dial.now_or_never(), Some(Err(Error::Timeout))));
        });
    }

    #[cfg(not(feature = "external"))]
    #[rstest::rstest]
    #[case::woken(Duration::ZERO)]
    #[case::scheduled(Duration::from_millis(1))]
    fn test_multihead_idle_jump_respects_worker_send(#[case] latency: Duration) {
        Runner::timed(Duration::from_millis(10)).orchestrate(|world| async move {
            // The only scheduled event before the write is the reader's 60 s deadline.
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut tx, _) = a.dial(addr).await.unwrap();
            let (_, _, mut rx) = listener.accept().await.unwrap();
            world
                .network()
                .add_link(a.ip(), b.ip(), network::Link::new(latency))
                .unwrap();

            // A send finishes between the first ready check and the clock update.
            //
            // executor   recv -> 1 ms -> idle ----------------> select next event
            // worker                       send -> read 1 ms
            let admission = world.current() + Duration::from_millis(1);
            BEFORE_LOCK.set(Some(Box::new(move || {
                std::thread::spawn(move || {
                    tx.send(b"ok").now_or_never().unwrap().unwrap();
                    assert_eq!(a.current(), admission);
                })
                .join()
                .unwrap();
            })));

            // An immediate wake and a scheduled arrival both beat the timeout.
            let data = rx.recv(2).await.unwrap();
            assert_eq!(data.coalesce(), b"ok");
            assert_eq!(world.current(), admission + latency);
        });
    }

    #[test]
    fn test_multihead_first_stop_survives_crash() {
        Runner::default().orchestrate(|world| async move {
            // Publish a value and keep the first subscription alive.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let held = host.context().stopped();
            let mut first = Box::pin(host.context().stop(7, None));
            assert!(first.as_mut().now_or_never().is_none());
            let pending = host.context();
            let completed = host.context();
            let timed = host.context();
            let saved = pending.stopped();

            // A crash cannot change the published value or complete a pending stop.
            host.crash();
            assert_eq!(saved.await.unwrap(), 7);
            assert!(matches!(pending.stopped().now_or_never(), Some(Ok(7))));
            let mut again = Box::pin(pending.stop(8, None));
            assert!(again.as_mut().now_or_never().is_none());
            assert!(matches!(
                timed.stop(9, Some(Duration::ZERO)).await,
                Err(Error::Timeout)
            ));

            // All callers share one completion. The replacement starts independently.
            drop(held);
            first.await.unwrap();
            again.await.unwrap();
            assert!(matches!(completed.stopped().now_or_never(), Some(Ok(7))));
            assert!(matches!(
                completed.stop(10, None).now_or_never(),
                Some(Ok(()))
            ));
            assert!(host.restart().stopped().now_or_never().is_none());
        });
    }

    #[test]
    fn test_stop_cannot_publish_after_crash() {
        struct Queued(Context);

        impl Drop for Queued {
            fn drop(&mut self) {
                // A worker that checked its context before revocation can still
                // reach the publisher during cancellation.
                let host = &self.0.host;
                assert!(matches!(self.0.stopped().now_or_never(), Some(Err(_))));
                assert!(host.shutdown.stop(7, &host.revoked).is_none());
            }
        }

        Runner::default().orchestrate(|world| async move {
            // Cancellation drops the captured context before polling the task.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let queued = Queued(host.context());
            let listener = host.context().stopped();
            let old = host.context();
            let _task = host.context().spawn(move |_| async move {
                let _queued = queued;
                pending::<()>().await;
            });

            // No caller can publish a value during or after the crash.
            host.crash();
            assert!(matches!(listener.now_or_never(), Some(Err(_))));
            assert!(matches!(old.stop(8, None).await, Err(Error::Closed)));
            assert!(host.restart().stopped().now_or_never().is_none());
        });
    }

    #[test]
    fn test_multihead_crash_closes_shutdown_waiters() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(IpAddr::from([10, 0, 0, 1]));
            let old = host.context();
            let stopped = old.stopped();

            // Keeping a context alive must not keep its incarnation's signal open.
            host.crash();
            let new = host.restart();
            assert!(stopped.now_or_never().is_some_and(|result| result.is_err()));
            assert!(old.stopped().await.is_err());

            // A graceful stop on the replacement reaches only its own listeners.
            let signal = new.stopped();
            let stop = new.child("stopper").spawn(|ctx| ctx.stop(7, None));
            assert_eq!(signal.await.unwrap(), 7);
            stop.await.unwrap().unwrap();
        });
    }

    #[test]
    fn test_multihead_crash_during_spawn_releases_captures() {
        Runner::default().orchestrate(|world| async move {
            let target = world.host(IpAddr::from([10, 0, 0, 1]));
            let peer = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(peer.ip(), 8080);
            let listener = peer.bind(addr).await.unwrap();

            // The synchronous factory can revoke the context before returning its future.
            let handle: Handle<()> = target.context().spawn(move |_| {
                target.crash();
                async move {
                    drop(listener);
                    panic!("a revoked task ran");
                }
            });

            // Rebinding must succeed before the executor polls another task.
            let _listener = peer.bind(addr).await.unwrap();
            assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
        });
    }

    /// A restart preserves the storage digest while old handles stay outside the run's audit.
    #[test]
    fn test_multihead_restart_rejects_stale_blob_operations() {
        Runner::default().orchestrate(|world| async move {
            // The same durable bytes back the live, crashed and restarted host.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let ctx = host.context();
            let (old, _) = ctx.open("p", b"key").await.unwrap();
            old.write_at(0, b"saved", WriteOptions::SYNC).await.unwrap();
            let digest = host.storage_audit();
            host.crash();
            assert_eq!(host.storage_audit(), digest);
            let fresh = host.restart();
            assert_eq!(fresh.storage_audit(), digest);

            // The old namespace cannot inspect or remove the restored data.
            assert!(matches!(ctx.scan("p").await, Err(Error::Closed)));
            assert!(matches!(ctx.remove("p", None).await, Err(Error::Closed)));

            // Even empty requests must stop before auditing the old blob.
            let before = world.auditor().state();
            let options = ReadOptions::default();
            assert!(matches!(
                old.read_at(0, 0, options).await,
                Err(Error::Closed)
            ));
            let buf = crate::IoBufMut::with_capacity(1);
            assert!(matches!(
                old.read_at_buf(0, 0, buf, options).await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                old.write_at(0, b"", WriteOptions::default()).await,
                Err(Error::Closed)
            ));
            assert!(matches!(old.resize(0).await, Err(Error::Closed)));
            assert!(matches!(old.sync().await, Err(Error::Closed)));
            assert!(matches!(old.start_sync().await.await, Err(Error::Closed)));
            assert_eq!(world.auditor().state(), before);
        });
    }

    #[test]
    fn test_multihead_crash_during_buffer_conversion() {
        struct Payload(Host);

        impl From<Payload> for IoBufs {
            fn from(payload: Payload) -> Self {
                payload.0.crash();
                IoBuf::from(b"x").into()
            }
        }

        Runner::default().orchestrate(|world| async move {
            let host = world.host(IpAddr::from([10, 0, 0, 1]));
            let (blob, _) = host.context().open("partition", b"key").await.unwrap();

            // Input conversion runs caller code before the write enters storage.
            let result = blob.write_at(0, Payload(host), WriteOptions::SYNC).await;
            assert!(matches!(result, Err(Error::Closed)), "{result:?}");
        });
    }

    #[rstest::rstest]
    #[case::host(false)]
    #[case::world(true)]
    fn test_multihead_crash_freezes_fault_configuration(#[case] whole_world: bool) {
        struct SetFault(storage::Oracle);

        impl Drop for SetFault {
            fn drop(&mut self) {
                self.0.set_open_rate(Some(probability!(1.0)));
            }
        }

        let ip = IpAddr::from([10, 0, 0, 1]);
        let ((), checkpoint) = Runner::default().orchestrate_and_recover(|world| async move {
            let host = world.host(ip);
            let config = SetFault(host.context().storage());

            // Cancellation runs user code with a reference to the retired configuration.
            let _task = host.context().spawn(move |_| async move {
                let _config = config;
                pending::<()>().await;
            });
            if !whole_world {
                host.crash();
                host.restart().open("partition", b"key").await.unwrap();
            }
        });

        // Recovery uses the configuration in effect at the crash.
        Runner::from(checkpoint).orchestrate(|world| async move {
            world
                .host(ip)
                .context()
                .open("partition", b"key")
                .await
                .unwrap();
        });
    }

    #[cfg(not(feature = "external"))]
    #[test]
    fn test_multihead_crashed_alarm_does_not_advance_a_cycle() {
        let runner =
            Runner::new(Config::default().with_cycle(NZDuration!(Duration::from_millis(1))));
        runner.orchestrate(|world| async move {
            let host = world.host(IpAddr::from([10, 0, 0, 1]));
            let start = world.current();
            let (ready, registered) = oneshot::channel();
            let _task = host.context().spawn(move |ctx| async move {
                let _ = ready.send(());
                ctx.sleep_until(start + Duration::from_millis(100)).await;
            });
            registered.await.unwrap();
            host.crash();

            // A dead task's alarm falls half a cycle before the only live deadline.
            let deadline = start + Duration::from_micros(100_500);
            world.sleep_until(deadline).await;
            assert_eq!(world.current(), deadline);
        });
    }

    /// Drop this at the point where the worker must wait for task cancellation.
    struct Pause {
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl Drop for Pause {
        fn drop(&mut self) {
            self.entered.send(()).unwrap();
            self.release.recv().unwrap();
        }
    }

    /// Return once the worker is paused. Canceling the owner's task releases and joins it.
    fn finish_during_teardown(owner: Context, work: impl FnOnce(Pause) + Send + 'static) {
        struct Finish {
            release: std::sync::mpsc::Sender<()>,
            worker: Option<std::thread::JoinHandle<()>>,
        }

        impl Drop for Finish {
            fn drop(&mut self) {
                self.release.send(()).unwrap();
                self.worker.take().unwrap().join().unwrap();
            }
        }

        // Wait for the operation to reach the boundary under test.
        let (entered, entering) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            work(Pause {
                entered,
                release: released,
            })
        });
        entering.recv().unwrap();

        // Finish the worker before the runner checks for escaped handles.
        let finish = Finish {
            release,
            worker: Some(worker),
        };
        let _task = owner.spawn(move |_| async move {
            let _finish = finish;
            pending::<()>().await;
        });
    }

    #[rstest::rstest]
    #[case::root(false)]
    #[case::caught_task(true)]
    fn test_crash_propagates_cleanup_panic(
        #[case] caught: bool,
        #[values(false, true)] replay: bool,
    ) {
        struct PanicOnDrop;

        impl AsRef<[u8]> for PanicOnDrop {
            fn as_ref(&self) -> &[u8] {
                b"first"
            }
        }

        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                panic!("host cleanup failed");
            }
        }

        // Release the owner during task cancellation or after storage replay.
        let ip = IpAddr::from([10, 0, 0, 1]);
        let result = catch_unwind(|| {
            let runner = Runner::new(Config::default().with_catch_panics(caught));
            runner.orchestrate_and_recover(|world| async move {
                let host = world.host(ip);
                host.resolver_register("peer", Some(vec![ip]));
                let guard = PanicOnDrop;
                if replay {
                    let ctx = host.context();
                    ctx.storage()
                        .set_config(FaultConfig::in_call_order().write(WriteConfig {
                            failure_rate: probability!(0.0),
                            retention_rate: probability!(1.0),
                            mode: PartialWriteMode::Prefix,
                        }));
                    let (blob, _) = ctx.open("p", b"key").await.unwrap();
                    blob.write_at(0, Bytes::from_owner(guard), WriteOptions::default())
                        .await
                        .unwrap();
                    blob.write_at(5, b"last", WriteOptions::default())
                        .await
                        .unwrap();
                } else {
                    let _task = host.context().spawn(move |_| async move {
                        let _guard = guard;
                        pending::<()>().await;
                    });
                }

                // A wake can retain the last task after the crash removes it from the table.
                // Its future must still be canceled before the panic reaches the caller.
                if caught {
                    let last = host.context().spawn(|_| pending::<()>());
                    let waking = world
                        .executor()
                        .tasks
                        .running
                        .lock()
                        .values()
                        .next_back()
                        .unwrap()
                        .clone();

                    // A task on another host can observe the panic through its handle.
                    let other = world.host(IpAddr::from([10, 0, 0, 2]));
                    let crash = other.context().spawn(move |_| async move { host.crash() });
                    assert!(matches!(crash.await, Err(Error::Exited)));
                    assert!(matches!(last.now_or_never(), Some(Err(Error::Closed))));
                    drop(waking);
                } else {
                    host.crash();
                }
            })
        });

        // A caught task panic permits recovery. A root panic must retain its original payload.
        if caught {
            let ((), checkpoint) = result.unwrap();
            Runner::from(checkpoint).orchestrate(|world| async move {
                let saved = world.host(ip);
                assert_eq!(saved.context().resolve("peer").await.unwrap(), vec![ip]);
                if replay {
                    assert_eq!(saved.logical_blob("p", b"key").unwrap(), b"firstlast");
                }
            });
        } else {
            let Err(payload) = result else {
                panic!("root should have panicked");
            };
            assert_eq!(payload.downcast_ref::<&str>(), Some(&"host cleanup failed"));
        }
    }

    #[test]
    fn test_worker_crash_revokes_selected_task() {
        Runner::default().orchestrate(|world| async move {
            // Cancel the first task before the selected one, in registration order.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let (entered, entering) = std::sync::mpsc::channel();
            let (release, released) = std::sync::mpsc::channel();
            let pause = Pause {
                entered,
                release: released,
            };
            let (parked, parking) = oneshot::channel();
            let _first = host.context().spawn(move |_| async move {
                let _pause = pause;
                parked.send(()).unwrap();
                pending::<()>().await;
            });
            parking.await.unwrap();

            // Driver    select second -----------> lock its future -> poll?
            // Worker             revoke -> drop first --------------------> drop second
            let second = host.context().spawn(|_| async {});
            let (send, receive) = oneshot::channel();
            BEFORE_LOCK.set(Some(Box::new(move || {
                let worker = std::thread::spawn(move || host.crash());
                entering.recv().unwrap();
                send.send(worker).unwrap();
            })));

            // The selected task must stay unpolled even though its future is still present.
            let worker = receive.await.unwrap();
            release.send(()).unwrap();
            worker.join().unwrap();
            assert!(matches!(second.await, Err(Error::Closed)));
        });
    }

    #[rstest::rstest]
    #[case::crash(true)]
    #[case::teardown(false)]
    fn test_shutdown_notifies_before_task_cleanup(#[case] crash: bool) {
        struct Cleanup {
            signal: Signal,
            wakes: Arc<WakeCount>,
            result: std::sync::mpsc::Sender<(usize, bool)>,
        }

        impl Drop for Cleanup {
            fn drop(&mut self) {
                let wakes = self.wakes.0.load(Ordering::Relaxed);
                let closed = matches!((&mut self.signal).now_or_never(), Some(Err(_)));
                self.result.send((wakes, closed)).unwrap();
            }
        }

        let (send, receive) = std::sync::mpsc::channel();
        Runner::default().orchestrate(|world| async move {
            // A destructor can join a worker parked on this subscription.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let mut signal = host.context().stopped();
            let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
            let wake = waker(wakes.clone());
            assert!(
                signal
                    .poll_unpin(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );

            // Observe the join point without blocking if the notification is missing.
            let cleanup = Cleanup {
                signal,
                wakes,
                result: send,
            };
            let _task = host.context().spawn(move |_| async move {
                let _cleanup = cleanup;
                pending::<()>().await;
            });
            if crash {
                host.crash();
            }
        });
        assert_eq!(receive.try_recv(), Ok((1, true)));
    }

    #[test]
    fn test_shutdown_wakes_siblings_after_cleanup_panic() {
        struct PanicOnDrop;

        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                panic!("host cleanup failed");
            }
        }

        let cfg = Config::default().with_catch_panics(true);
        Runner::new(cfg).orchestrate(|world| async move {
            // The first shutdown observer crashes another host whose task panics on drop.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let victim = world.host(IpAddr::from([10, 0, 0, 1]));
            let bomb = PanicOnDrop;
            let _task = victim.context().spawn(move |_| async move {
                let _bomb = bomb;
                pending::<()>().await;
            });
            let mut first = host.context().stopped();
            let mut second = host.context().stopped();
            let crash = waker(Arc::new(CrashOnWake(victim)));
            assert!(
                first
                    .poll_unpin(&mut task::Context::from_waker(&crash))
                    .is_pending()
            );
            let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
            let wake = waker(wakes.clone());
            assert!(
                second
                    .poll_unpin(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );

            // The publisher fails, but the other subscriber must learn the value.
            let task = host.context().spawn(|ctx| ctx.stop(7, None));
            assert!(matches!(task.await, Err(Error::Exited)));
            assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
            assert_eq!(second.await.unwrap(), 7);
        });
    }

    #[test]
    fn test_multihead_nested_shutdown_panic_releases_signals() {
        struct Fail(Mutex<Option<Signal>>);

        impl ArcWake for Fail {
            fn wake_by_ref(this: &Arc<Self>) {
                let signal = this.0.lock().take();
                if let Some(signal) = signal {
                    std::panic::panic_any(signal);
                }
                panic!("first observer failed");
            }
        }

        Runner::default().orchestrate(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1]));
            let b = world.host(IpAddr::from([10, 0, 0, 2]));
            let c = world.host(IpAddr::from([10, 0, 0, 3]));
            let fail = |signal| waker(Arc::new(Fail(Mutex::new(signal))));

            // B waits for its last subscriber. Its completion callback holds C's signal.
            let held = b.context().stopped();
            let mut stop = Box::pin(b.context().stop(7, None));
            let completed = fail(Some(c.context().stopped()));
            assert!(
                stop.as_mut()
                    .poll(&mut task::Context::from_waker(&completed))
                    .is_pending()
            );

            // A crashes -> observer panics with B's signal -> B's callback panics with C's signal.
            let mut observers = [a.context().stopped(), a.context().stopped()];
            for (signal, wake) in observers.iter_mut().zip([fail(None), fail(Some(held))]) {
                assert!(
                    signal
                        .poll_unpin(&mut task::Context::from_waker(&wake))
                        .is_pending()
                );
            }
            let failure = catch_unwind(AssertUnwindSafe(|| a.crash())).unwrap_err();

            // Both shutdowns must finish without replacing A's first failure.
            assert_eq!(
                failure.downcast_ref::<&str>(),
                Some(&"first observer failed")
            );
            assert!(matches!(stop.now_or_never(), Some(Ok(()))));
            assert!(matches!(
                c.context().stop(9, None).now_or_never(),
                Some(Ok(()))
            ));
        });
    }

    #[test]
    fn test_worker_crashes_host_during_poll() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let (send, receive) = oneshot::channel();

            // Cancellation reaches the earlier task before waiting for the active poll.
            let (held, canceled) = std::sync::mpsc::channel::<()>();
            let _first = host.context().spawn(move |_| async move {
                let _held = held;
                pending::<()>().await;
            });
            let task = host.context().spawn(move |ctx| async move {
                let mut shutdowns = FuturesUnordered::new();
                shutdowns.push(ctx.stopped());
                assert!(shutdowns.next().now_or_never().is_none());
                let mut listener = ctx.bind(SocketAddr::new(host.ip(), 8080)).await.unwrap();
                let worker = std::thread::spawn(move || host.crash());
                assert!(canceled.recv().is_err());

                // A listener that retries accept errors must see shutdown in this poll.
                let closed = matches!(listener.accept().now_or_never(), Some(Err(Error::Closed)));
                let stopping = matches!(shutdowns.next().now_or_never(), Some(Some(Err(_))));
                send.send((worker, closed, stopping)).unwrap();
                pending::<()>().await;
            });

            // Join outside the poll so the worker can finish canceling it.
            let (worker, closed, stopping) = receive.await.unwrap();
            worker.join().unwrap();
            assert!(matches!(task.await, Err(Error::Closed)));
            assert!(closed);
            assert!(stopping);
        });
    }

    #[test]
    fn test_caught_replay_failure_keeps_synced_range() {
        // Retain the resize, then exhaust the script selecting the unsynced byte.
        let faults = FaultConfig::in_call_order()
            .resize(ResizeConfig {
                failure_rate: probability!(0.5),
                partial_rate: probability!(0.0),
            })
            .write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.5),
                mode: PartialWriteMode::Subset,
            });
        let config = Config::default()
            .with_catch_panics(true)
            .with_rng(ScriptedRng::new([u64::MAX, 0]))
            .with_storage_fault_config(faults);
        Runner::new(config).orchestrate(|world| async move {
            let victim = world.host(Ipv4Addr::LOCALHOST.into());
            let ctx = victim.context();

            // The retained resize can truncate the synchronized suffix during replay.
            let (blob, _) = ctx.open("p", b"b").await.unwrap();
            blob.write_at(0, b"AB", WriteOptions::SYNC).await.unwrap();
            blob.resize(0).await.unwrap();
            blob.write_at(0, b"v", WriteOptions::default())
                .await
                .unwrap();
            blob.write_at(1, b"X", WriteOptions::SYNC).await.unwrap();

            // Catch the replay panic in a different host. Inspect the durable image on restart.
            let host = victim.clone();
            let peer = world.host(IpAddr::from([10, 0, 0, 2]));
            let task = peer.context().spawn(move |_| async move { host.crash() });
            assert!(matches!(task.await, Err(Error::Exited)));

            // Reapplying the acknowledged byte cannot depend on the optional draw.
            let recovered = victim.restart();
            let (_, len) = recovered.open("p", b"b").await.unwrap();
            assert_eq!(len, 2);
            assert_eq!(victim.logical_blob("p", b"b").unwrap()[1], b'X');
        });
    }

    #[rstest::rstest]
    #[case::shutdown_callback(false, false)]
    #[case::teardown_replay(true, false)]
    #[case::crash_replay(true, true)]
    fn test_teardown_panic_keeps_executor_alive_for_cleanup(
        #[case] replay: bool,
        #[case] crash: bool,
    ) {
        struct PanicOnWake;

        impl ArcWake for PanicOnWake {
            fn wake_by_ref(_: &Arc<Self>) {
                panic!("shutdown callback failed");
            }
        }

        struct Cleanup(Context, std::sync::mpsc::Sender<bool>);

        impl Drop for Cleanup {
            fn drop(&mut self) {
                // Reading the clock with a dead executor would panic during unwinding.
                self.1.send(self.0.executor.upgrade().is_some()).unwrap();
            }
        }

        // Fail during replay or while waking an existing shutdown listener.
        let faults = FaultConfig::in_call_order().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(0.5),
            mode: PartialWriteMode::Subset,
        });
        let cfg = Config::default()
            .with_rng(ScriptedRng::new([]))
            .with_storage_fault_config(faults);
        let (send, receive) = std::sync::mpsc::channel();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(cfg).orchestrate(|world| async move {
                let host = world.host(Ipv4Addr::LOCALHOST.into());
                let ctx = host.context();
                let mut signal = ctx.stopped();
                if replay {
                    let (blob, _) = ctx.open("partition", b"key").await.unwrap();
                    blob.write_at(0, b"x", WriteOptions::default())
                        .await
                        .unwrap();
                } else {
                    let wake = waker(Arc::new(PanicOnWake));
                    assert!(
                        signal
                            .poll_unpin(&mut task::Context::from_waker(&wake))
                            .is_pending()
                    );
                }

                // The task holds the shutdown subscription until cancellation and
                // needs its context when cleanup runs.
                let cleanup = Cleanup(ctx, send);
                let _task = host.context().spawn(move |_| async move {
                    let _cleanup = cleanup;
                    let _signal = signal;
                    pending::<()>().await;
                });

                // The same replay can run at explicit crash or at controller return.
                if crash {
                    host.crash();
                }
            });
        }));

        // Propagate the original failure only after canceling the pending task.
        let expected = if replay {
            "scripted RNG consumed more samples than expected"
        } else {
            "shutdown callback failed"
        };
        let panic = result.unwrap_err();
        assert!(crate::utils::extract_panic_message(&*panic).contains(expected));
        assert_eq!(receive.try_recv(), Ok(true));
    }

    #[test]
    fn test_shutdown_callback_cannot_edit_checkpoint() {
        struct Partition(network::Oracle, IpAddr, IpAddr, Arc<AtomicBool>);
        impl ArcWake for Partition {
            fn wake_by_ref(this: &Arc<Self>) {
                this.0.partition(this.1, this.2);
                this.3.store(true, Ordering::Relaxed);
            }
        }

        // Attempt to cut the link from a callback that runs as shutdown closes.
        let a = IpAddr::from([10, 0, 0, 1]);
        let b = IpAddr::from([10, 0, 0, 2]);
        let called = Arc::new(AtomicBool::new(false));
        let observer = called.clone();
        let (signal, checkpoint) = Runner::default().orchestrate_and_recover(|world| {
            let mut signal = world.host(a).context().stopped();
            let _other = world.host(b);
            let wake = waker(Arc::new(Partition(world.network(), a, b, observer)));
            assert!(
                signal
                    .poll_unpin(&mut task::Context::from_waker(&wake))
                    .is_pending()
            );
            ready(signal)
        });

        // The saved topology must still allow a new connection.
        assert!(called.load(Ordering::Relaxed));
        assert!(matches!(signal.now_or_never(), Some(Err(_))));
        Runner::from(checkpoint).orchestrate(|world| async move {
            let ctx = world.host(b).context();
            let addr = SocketAddr::new(b, 9090);
            let _listener = ctx.bind(addr).await.unwrap();
            let _connection = world.host(a).context().dial(addr).await.unwrap();
        });
    }

    #[test]
    fn test_teardown_closes_admission_before_revocation() {
        let (send, receive) = std::sync::mpsc::channel();
        Runner::default().orchestrate(|world| async move {
            // The controller can still inspect running hosts during retirement.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            BEFORE_LOCK.set(Some(Box::new(move || {
                assert!(world.executor().hosts.try_lock().is_some());

                // The host is still live, but teardown has closed admission.
                let rejected = catch_unwind(AssertUnwindSafe(|| host.context())).is_err();
                send.send(rejected).unwrap();
            })));
        });
        assert!(receive.try_recv().unwrap());
    }

    #[test]
    fn test_teardown_preserves_settings_after_worker_crash() {
        let ip = IpAddr::from([10, 0, 0, 2]);
        let ((), checkpoint) = Runner::default().orchestrate_and_recover(|world| async move {
            // Teardown collects both hosts before revoking the first.
            world.host(IpAddr::from([10, 0, 0, 1]));
            let other = world.host(ip);
            let oracle = other.context().storage();
            BEFORE_LOCK.set(Some(Box::new(move || {
                oracle.set_open_rate(Some(probability!(1.0)));
                std::thread::spawn(move || other.crash()).join().unwrap();
                oracle.set_open_rate(None);
            })));
        });

        // The worker owns the saved image, including the last live fault policy.
        Runner::from(checkpoint).orchestrate(|world| async move {
            let ctx = world.host(ip).context();
            assert!(matches!(ctx.open("p", b"key").await, Err(Error::Io(_))));
        });
    }

    #[test]
    fn test_worker_crash_owns_cancellation_during_teardown() {
        let (observed, closed) = std::sync::mpsc::channel();
        Runner::default().orchestrate(|world| async move {
            // Hold an admitted open so crash waits between revocation and replay.
            let owner = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let host = world.host(IpAddr::from([10, 0, 0, 2]));
            let victim = host.context();
            let revoked = victim.host.revoked.clone();
            let opener = host.context();
            let (send, receive) = std::sync::mpsc::channel::<Handle<()>>();
            finish_during_teardown(owner, move |pause| {
                let (entered, entering) = std::sync::mpsc::channel();
                let (release, released) = std::sync::mpsc::channel();
                opener.host.opens.pause_namespace(entered, released);
                let open = std::thread::spawn(move || {
                    opener.open("p", b"key").now_or_never().unwrap().unwrap();
                });
                entering.recv().unwrap();
                let crash = std::thread::spawn(move || {
                    let task = receive.recv().unwrap();
                    host.crash();
                    observed
                        .send(matches!(task.now_or_never(), Some(Err(Error::Closed))))
                        .unwrap();
                });

                // Teardown cancels the owner's task first. Finish the crash inside that drop.
                drop(pause);
                release.send(()).unwrap();
                open.join().unwrap();
                crash.join().unwrap();
            });

            // The worker must revoke the victim before the root returns.
            send.send(victim.child("victim").spawn(|_| pending::<()>()))
                .unwrap();
            while !revoked.is_set() {
                std::thread::yield_now();
            }
            assert!(matches!(victim.stopped().now_or_never(), Some(Err(_))));
        });
        assert!(closed.try_recv().unwrap());
    }

    #[rstest::rstest]
    #[case::crash(false)]
    #[case::restart(true)]
    fn test_worker_crash_overlaps_teardown(#[case] restart: bool) {
        let ip = IpAddr::from([10, 0, 0, 1]);
        let ((), checkpoint) = Runner::default().orchestrate_and_recover(|world| async move {
            // Both the worker and the runner see this incarnation before its image is saved.
            let host = world.host(ip);
            let (blob, _) = host.context().open("p", b"k").await.unwrap();
            blob.write_at(0, b"saved", WriteOptions::SYNC)
                .await
                .unwrap();
            let other = world.host(IpAddr::from([10, 0, 0, 2]));
            finish_during_teardown(other.context(), move |pause| {
                // Canceling this task pauses the crash before it publishes the image.
                let _task = host.context().spawn(move |_| async move {
                    let _pause = pause;
                    pending::<()>().await;
                });

                // Teardown starts during cancellation and must bar a replacement.
                if restart {
                    assert!(catch_unwind(AssertUnwindSafe(|| host.restart())).is_err());
                } else {
                    host.crash();
                }
            });
        });

        // Taking a second snapshot would replace the synced blob with an empty image.
        Runner::from(checkpoint).orchestrate(|world| async move {
            assert_eq!(world.host(ip).logical_blob("p", b"k").unwrap(), b"saved");
        });
    }

    #[test]
    fn test_worker_spawn_overlaps_single_host_teardown() {
        Runner::default().start(|ctx| async move {
            // The task factory starts before teardown and returns after the task sweep.
            finish_during_teardown(ctx.child("owner"), move |pause| {
                let task = ctx.spawn(move |child| {
                    drop(pause);
                    async move { drop(child) }
                });
                assert!(matches!(task.now_or_never(), Some(Err(Error::Closed))));
            });
        });
    }

    #[test]
    fn test_worker_dns_conversion_overlaps_teardown() {
        struct Name(Pause);

        impl From<Name> for String {
            fn from(name: Name) -> Self {
                drop(name.0);
                "late".into()
            }
        }

        // Conversion does not admit a write to the host's DNS table.
        let ip = IpAddr::from([10, 0, 0, 1]);
        let ((), checkpoint) = Runner::default().orchestrate_and_recover(|world| async move {
            let host = world.host(ip);
            finish_during_teardown(host.context(), move |pause| {
                host.resolver_register(Name(pause), Some(vec![ip]));
            });
        });

        // Only updates admitted before teardown belong to the recovered image.
        Runner::from(checkpoint).orchestrate(|world| async move {
            assert!(world.host(ip).context().resolve("late").await.is_err());
        });
    }

    #[rstest::rstest]
    #[case::dns(false)]
    #[case::sleep(true)]
    fn test_multihead_worker_finishes_during_teardown(#[case] sleep: bool) {
        let ip = IpAddr::from([10, 0, 0, 1]);
        let (audit, checkpoint) = Runner::default().orchestrate_and_recover(|world| async move {
            // Pause an admitted DNS write or an alarm about to enter the heap.
            let host = world.host(ip);
            let owner = host.context();
            let context = host.context();
            let alarm = world.sleep(Duration::from_secs(1));
            finish_during_teardown(owner, move |pause| {
                if sleep {
                    // Only the alarm could retain this host beyond the worker's lifetime.
                    let wake = waker(Arc::new(CrashOnWake(host)));
                    let mut alarm = Box::pin(alarm);
                    BEFORE_LOCK.set(Some(Box::new(move || drop(pause))));
                    assert!(
                        alarm
                            .as_mut()
                            .poll(&mut task::Context::from_waker(&wake))
                            .is_pending()
                    );
                } else {
                    let mut dns = context.dns().unwrap();
                    drop(pause);
                    update_dns(
                        &context.host.auditor,
                        &mut dns,
                        "peer".into(),
                        Some(vec![ip]),
                    );
                }
            });
            world.auditor()
        });

        // The saved DNS table and audit history must include the same admitted update.
        assert_eq!(checkpoint.auditor().state(), audit.state());
        if !sleep {
            Runner::from(checkpoint).orchestrate(|world| async move {
                assert_eq!(
                    world.host(ip).context().resolve("peer").await.unwrap(),
                    vec![ip]
                );
            });
        }
    }

    #[test]
    fn test_teardown_drops_work_while_a_wake_holds_the_task() {
        let (worker, waking) = Runner::default().start(|context| async move {
            // Park a child that owns its context until cancellation.
            let (ready, parked) = oneshot::channel();
            let worker = context.child("worker").spawn(move |child| async move {
                let _child = child;
                ready.send(()).unwrap();
                pending::<()>().await;
            });
            parked.await.unwrap();

            // An external wake can pause after upgrading its weak task reference.
            let executor = context.executor();
            let waking = executor
                .tasks
                .running
                .lock()
                .values()
                .find(|task| matches!(task.mode, Mode::Work(_)))
                .unwrap()
                .clone();
            (worker, waking)
        });

        // Shutdown must finish before the waking thread resumes.
        assert!(matches!(worker.now_or_never(), Some(Err(Error::Closed))));
        drop(waking);
    }

    #[test]
    fn test_factory_panic_retires_storage() {
        let mut saved = None;
        let config = Config::default().with_storage_fault_config(FaultConfig::in_call_order());
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config).start(|ctx| -> std::future::Ready<()> {
                saved = Some(
                    ctx.open("partition", b"key")
                        .now_or_never()
                        .unwrap()
                        .unwrap()
                        .0,
                );
                panic!("factory panic");
            });
        }));
        assert!(result.is_err());

        // Even a factory that never returned a future leaves a retired blob.
        let blob = saved.unwrap();
        let result = blob.write_at(0, b"x", WriteOptions::SYNC).now_or_never();
        assert!(matches!(result, Some(Err(Error::Closed))), "{result:?}");
    }

    #[test]
    fn test_multihead_isolated_storage_metrics_dns_and_networking() {
        let run = || {
            let runner = Runner::seeded(42);
            let (audit, checkpoint) = runner.orchestrate_and_recover(|world| async move {
                let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
                let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
                let ip3 = IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 3));
                let h1 = world.host(ip1);
                let h2 = world.host(ip2);
                let h3 = world.host(ip3);

                let c1 = h1.context();
                let c2 = h2.context();
                let c3 = h3.context();
                assert_eq!(c1.ip(), ip1);
                assert_eq!(c2.ip(), ip2);
                assert_eq!(c3.ip(), ip3);

                // Storage is genuinely isolated across hosts for the same partition and blob.
                let (b1, _) = c1.open("state", b"key").await.unwrap();
                let (b2, _) = c2.open("state", b"key").await.unwrap();
                b1.write_at(0, b"host-one", WriteOptions::SYNC)
                    .await
                    .unwrap();
                b2.write_at(0, b"host-two", WriteOptions::SYNC)
                    .await
                    .unwrap();
                assert_eq!(
                    b1.read_at(0, 8, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce(),
                    b"host-one"
                );
                assert_eq!(
                    b2.read_at(0, 8, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce(),
                    b"host-two"
                );
                assert_ne!(h1.storage_audit(), h2.storage_audit());
                drop((b1, b2));

                // Metrics are isolated per host with no collision on identical metric names.
                let m1: Counter = c1.register("requests", "help", raw::Counter::default());
                let m2: Counter = c2.register("requests", "help", raw::Counter::default());
                m1.inc_by(7u64);
                m2.inc_by(19u64);
                assert!(c1.encode().contains("requests_total 7"));
                assert!(!c1.encode().contains("requests_total 19"));
                assert!(c2.encode().contains("requests_total 19"));
                assert!(!c3.encode().contains("requests_total"));
                drop((m1, m2));

                // DNS tables are isolated per host.
                h1.resolver_register("peer.local", Some(vec![ip2]));
                h2.resolver_register("peer.local", Some(vec![ip1]));
                assert_eq!(c1.resolve("peer.local").await.unwrap(), vec![ip2]);
                assert_eq!(c2.resolve("peer.local").await.unwrap(), vec![ip1]);
                assert!(c3.resolve("peer.local").await.is_err());

                // Hosts communicate over IPv4 and IPv6 on the shared fabric, including loopback.
                let mut l1 = c1.bind(SocketAddr::new(ip1, 8080)).await.unwrap();
                let mut l3 = c3.bind(SocketAddr::new(ip3, 8080)).await.unwrap();
                let (mut s2, _) = c2.dial(SocketAddr::new(ip1, 8080)).await.unwrap();
                let (peer_addr, _, mut r1) = l1.accept().await.unwrap();
                assert_eq!(peer_addr.ip(), ip2);
                s2.send(IoBuf::from(b"ping")).await.unwrap();
                assert_eq!(r1.recv(4).await.unwrap().coalesce(), b"ping");

                let local = world.host(IpAddr::V4(Ipv4Addr::LOCALHOST)).context();
                let (mut local_sink, _) = local.dial(SocketAddr::new(ip3, 8080)).await.unwrap();
                let (local_addr, _, mut r3) = l3.accept().await.unwrap();
                assert_eq!(local_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
                local_sink.send(IoBuf::from(b"v6")).await.unwrap();
                assert_eq!(r3.recv(2).await.unwrap().coalesce(), b"v6");

                world.auditor().state()
            });

            // Checkpoint preserves every host's durable storage and DNS across restart.
            Runner::from(checkpoint).orchestrate(|world| async move {
                let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
                let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
                let h1 = world.host(ip1);
                let h2 = world.host(ip2);
                let c1 = h1.context();
                let c2 = h2.context();
                let (b1, len1) = c1.open("state", b"key").await.unwrap();
                let (b2, len2) = c2.open("state", b"key").await.unwrap();
                assert_eq!(len1, 8);
                assert_eq!(len2, 8);
                assert_eq!(
                    b1.read_at(0, 8, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce(),
                    b"host-one"
                );
                assert_eq!(
                    b2.read_at(0, 8, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce(),
                    b"host-two"
                );
                assert_eq!(c1.resolve("peer.local").await.unwrap(), vec![ip2]);
                assert_eq!(c2.resolve("peer.local").await.unwrap(), vec![ip1]);
            });
            audit
        };

        // Identical seeds produce identical audit digests.
        assert_eq!(run(), run());
    }

    #[test]
    fn test_multihead_crash_restart_and_independent_stop() {
        Runner::seeded(7).orchestrate(|world| async move {
            let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
            let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
            let h1 = world.host(ip1);
            h1.context()
                .storage()
                .set_config(FaultConfig::in_call_order());
            let h2 = world.host(ip2);
            let c1 = h1.context();
            let c2 = h2.context();

            // Independent stop on h2 does not trigger h1's stopped signal.
            let h1_sig = c1.stopped();
            let h2_sig = c2.stopped();
            let stop_h2 = c2.child("stopper").spawn(|ctx| async move {
                ctx.stop(9, None).await.unwrap();
            });
            assert_eq!(h2_sig.await.unwrap(), 9);
            stop_h2.await.unwrap();
            assert!(h1_sig.now_or_never().is_none());

            // Write durable + unsynced data on h1, open a connection to h2, and spawn a worker.
            let (b1, _) = c1.open("p", b"b").await.unwrap();
            b1.write_at(0, b"sync", WriteOptions::SYNC).await.unwrap();
            b1.write_at(0, b"lost", WriteOptions::default())
                .await
                .unwrap();
            drop(b1);

            let mut l1 = c1.bind(SocketAddr::new(ip1, 7000)).await.unwrap();
            let (mut s2, mut r2) = c2.dial(SocketAddr::new(ip1, 7000)).await.unwrap();
            let (_, _s1, _r1) = l1.accept().await.unwrap();
            let worker = c1.child("worker").spawn(|ctx| async move {
                ctx.sleep(Duration::from_secs(100)).await;
            });
            drop(l1);

            // Crashing h1 aborts its task and connection and discards the unsynced write.
            h1.crash();
            assert!(matches!(worker.await, Err(Error::Closed)));
            assert!(matches!(
                s2.send(IoBuf::from(b"x")).await,
                Err(Error::SendFailed)
            ));
            assert!(matches!(r2.recv(1).await, Err(Error::RecvFailed)));
            assert!(matches!(
                c2.dial(SocketAddr::new(ip1, 7000)).await,
                Err(Error::ConnectionFailed)
            ));

            // Restart h1 from its durable write and reconnect h2 on the same port.
            let c1_restarted = h1.restart();
            let (b1_after, len) = c1_restarted.open("p", b"b").await.unwrap();
            assert_eq!(len, 4);
            assert_eq!(
                b1_after
                    .read_at(0, 4, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"sync"
            );
            let mut l1_after = c1_restarted.bind(SocketAddr::new(ip1, 7000)).await.unwrap();
            let (mut s2_after, _) = c2.dial(SocketAddr::new(ip1, 7000)).await.unwrap();
            let (_, _, mut r1_after) = l1_after.accept().await.unwrap();
            s2_after.send(IoBuf::from(b"ok")).await.unwrap();
            assert_eq!(r1_after.recv(2).await.unwrap().coalesce(), b"ok");
        });
    }

    #[test]
    fn test_multihead_crash_revokes_stale_context_and_reentrant_drop_and_pending_io() {
        struct CrashOnDrop {
            data: Vec<u8>,
            host: Host,
            dropped: Arc<AtomicBool>,
        }
        impl AsRef<[u8]> for CrashOnDrop {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        impl Drop for CrashOnDrop {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
                self.host.crash();
            }
        }

        // 1. Re-entrant crash() from Bytes::from_owner Drop must not overwrite durable snapshot,
        //    and a stale context cannot bind, dial or open storage after restart.
        Runner::seeded(11).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2));
            let host_a = world.host(ip_a);
            host_a.context().storage().set_config(FaultConfig {
                write_rate: Some(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                }),
                ..FaultConfig::in_call_order()
            });
            let host_b = world.host(ip_b);
            let old_a = host_a.context();
            let ctx_b = host_b.context();

            // Sync a blob on A, and write a retained unsynced blob carrying a re-entrant crash owner.
            let (synced, _) = old_a.open("p", b"synced").await.unwrap();
            synced
                .write_at(0, b"keep", WriteOptions::SYNC)
                .await
                .unwrap();
            drop(synced);

            let dropped = Arc::new(AtomicBool::new(false));
            let owner = CrashOnDrop {
                data: b"temp".to_vec(),
                host: host_a.clone(),
                dropped: dropped.clone(),
            };
            let (retained, _) = old_a.open("p", b"retained").await.unwrap();
            retained
                .write_at(0, Bytes::from_owner(owner), WriteOptions::default())
                .await
                .unwrap();
            drop(retained);

            let _lb = ctx_b.bind(SocketAddr::new(ip_b, 8080)).await.unwrap();
            host_a.crash();
            assert!(dropped.load(Ordering::SeqCst));

            // Stale context loses bind, dial, and storage authority while crashed.
            assert!(matches!(
                old_a.bind(SocketAddr::new(ip_a, 7000)).await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                old_a.dial(SocketAddr::new(ip_b, 8080)).await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                old_a.open("p", b"fresh").await,
                Err(Error::Closed)
            ));

            // Restart restores the synced blob and stale context stays revoked.
            let new_a = host_a.restart();
            let (synced_after, len) = new_a.open("p", b"synced").await.unwrap();
            assert_eq!(len, 4);
            assert_eq!(
                synced_after
                    .read_at(0, 4, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"keep"
            );
            assert!(matches!(
                old_a.bind(SocketAddr::new(ip_a, 7001)).await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                old_a.dial(SocketAddr::new(ip_b, 8080)).await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                old_a.open("p", b"fresh2").await,
                Err(Error::Closed)
            ));
        });

        // A scan or a later write can settle a mutation whose buffer owner crashes the host.
        for scan in [false, true] {
            Runner::seeded(17).orchestrate(|world| async move {
                let host = world.host(IpAddr::from([10, 0, 2, 7]));
                let ctx = host.context();
                let (blob, _) = ctx.open("p", b"key").await.unwrap();
                let dropped = Arc::new(AtomicBool::new(false));
                let owner = CrashOnDrop {
                    data: b"first".to_vec(),
                    host: host.clone(),
                    dropped: dropped.clone(),
                };
                ctx.storage().set_reorder_rate(probability!(0.99));
                let write = blob.write_at(0, Bytes::from_owner(owner), WriteOptions::SYNC);
                assert!(write.now_or_never().is_none());

                // Only release the owner after the operation has a result.
                ctx.storage().set_reorder_rate(probability!(0.0));
                if scan {
                    assert_eq!(ctx.scan("p").await.unwrap(), [b"key".to_vec()]);
                    assert!(dropped.load(Ordering::SeqCst));
                    assert_eq!(host.restart().scan("p").await.unwrap(), [b"key".to_vec()]);
                } else {
                    blob.write_at(0, b"final", WriteOptions::SYNC)
                        .await
                        .unwrap();
                    assert!(dropped.load(Ordering::SeqCst));
                    assert_eq!(host.logical_blob("p", b"key").unwrap(), b"final");
                }
            });
        }

        // 2. A pending reordered write held by the controller terminates with Error::Closed on host crash.
        Runner::timed(Duration::from_secs(5)).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 9));
            let host_a = world.host(ip_a);
            host_a.context().storage().set_config(FaultConfig {
                reorder_rate: probability!(0.99),
                ..Default::default()
            });
            let ctx_a = host_a.context();
            let (blob, _) = ctx_a.open("p", b"pending").await.unwrap();
            let mut write_fut = Box::pin(blob.write_at(0, b"data", WriteOptions::default()));
            assert!(write_fut.as_mut().now_or_never().is_none());
            host_a.crash();
            assert!(matches!(write_fut.await, Err(Error::Closed)));
        });
    }

    #[test]
    fn test_multihead_audit_scope_and_checkpoint_default_fault_isolation() {
        // Identical operations on distinct hosts produce distinct audit digests.
        let run_on = |use_first: bool| {
            Runner::seeded(5).orchestrate(|world| async move {
                let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 1));
                let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 2));
                let a = world.host(ip_a);
                let b = world.host(ip_b);
                if use_first {
                    a.resolver_register("peer", Some(vec![ip_a]));
                } else {
                    b.resolver_register("peer", Some(vec![ip_a]));
                }
                world.auditor().state()
            })
        };
        assert_ne!(run_on(true), run_on(false));

        // Faults on one host leave defaults for other hosts intact across recovery.
        let (_, checkpoint) = Runner::seeded(5).orchestrate_and_recover(|world| async move {
            world
                .host(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .context()
                .storage()
                .set_open_rate(Some(probability!(1.0)));
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 10));
            let a = world.host(ip_a);
            a.context().open("p", b"ok").await.unwrap();
        });
        Runner::from(checkpoint).orchestrate(|world| async move {
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 11));
            let b = world.host(ip_b);
            b.context().open("p", b"ok").await.unwrap();
        });
    }

    #[test]
    fn test_multihead_crash_drop_order_detached_auditor_and_fork_storage() {
        // 1. A crashing host task's Drop cannot dial a peer or commit a pending deferred SYNC write.
        type DeferredWrite = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;
        struct DropProbes {
            ctx: Context,
            peer: SocketAddr,
            deferred_write: Option<DeferredWrite>,
            dial_closed: Arc<AtomicBool>,
            write_closed: Arc<AtomicBool>,
        }
        impl Drop for DropProbes {
            fn drop(&mut self) {
                let dial_res = self.ctx.dial(self.peer).now_or_never().unwrap();
                self.dial_closed
                    .store(matches!(dial_res, Err(Error::Closed)), Ordering::SeqCst);
                if let Some(mut fut) = self.deferred_write.take() {
                    let write_res = fut.as_mut().now_or_never().unwrap();
                    self.write_closed
                        .store(matches!(write_res, Err(Error::Closed)), Ordering::SeqCst);
                }
            }
        }

        Runner::seeded(17).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 2));
            let host_a = world.host(ip_a);
            host_a.context().storage().set_config(FaultConfig {
                reorder_rate: probability!(0.99),
                ..FaultConfig::in_call_order()
            });
            let host_b = world.host(ip_b);
            let ctx_a = host_a.context();
            let ctx_b = host_b.context();

            let mut listener_b = ctx_b.bind(SocketAddr::new(ip_b, 9100)).await.unwrap();
            let (blob, _) = ctx_a.open("p", b"sync").await.unwrap();
            let mut deferred: Pin<Box<dyn Future<Output = Result<(), Error>> + Send>> =
                Box::pin(async move {
                    blob.write_at(0, IoBuf::from(b"late"), WriteOptions::SYNC)
                        .await
                });
            assert!(deferred.as_mut().now_or_never().is_none());

            // Make the write eligible to commit on its next poll. The destructor
            // must see a closed host when it polls the write during the crash.
            host_a
                .context()
                .storage()
                .set_reorder_rate(probability!(0.0));

            let dial_closed = Arc::new(AtomicBool::new(false));
            let write_closed = Arc::new(AtomicBool::new(false));
            let (parked_tx, parked_rx) = oneshot::channel();
            let probe = DropProbes {
                ctx: ctx_a.child("probe"),
                peer: SocketAddr::new(ip_b, 9100),
                deferred_write: Some(deferred),
                dial_closed: dial_closed.clone(),
                write_closed: write_closed.clone(),
            };
            let _task = ctx_a.child("parked").spawn(move |_| async move {
                let _probe = probe;
                let _ = parked_tx.send(());
                pending::<()>().await;
            });
            parked_rx.await.unwrap();

            host_a.crash();
            assert!(dial_closed.load(Ordering::SeqCst));
            assert!(write_closed.load(Ordering::SeqCst));
            assert!(listener_b.accept().now_or_never().is_none());

            // The old resolver cannot access the restarted host.
            assert!(matches!(ctx_a.resolve("peer").await, Err(Error::Closed)));

            // Restarted host must not see the unapplied deferred SYNC write.
            let restarted_a = host_a.restart();
            let (blob_after, len) = restarted_a.open("p", b"sync").await.unwrap();
            assert_eq!(len, 0);
            drop(blob_after);
        });

        // 2. Re-entrant Bytes::from_owner Drop calling destination Host::crash during Sink::send
        //    must not deadlock the deterministic network fabric.
        struct CrashDestOnDrop {
            data: Vec<u8>,
            host: Host,
            dropped: Arc<AtomicBool>,
        }
        impl AsRef<[u8]> for CrashDestOnDrop {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        impl Drop for CrashDestOnDrop {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
                self.host.crash();
            }
        }
        Runner::seeded(19).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 10));
            let host_a = world.host(ip_a);
            let ctx_a = host_a.context();
            let mut listener = ctx_a.bind(SocketAddr::new(ip_a, 9200)).await.unwrap();
            let (mut sink, _stream) = world
                .host(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .context()
                .dial(SocketAddr::new(ip_a, 9200))
                .await
                .unwrap();
            let (_, _a_sink, _a_stream) = listener.accept().await.unwrap();
            let dropped = Arc::new(AtomicBool::new(false));
            let owner = CrashDestOnDrop {
                data: b"boom".to_vec(),
                host: host_a,
                dropped: dropped.clone(),
            };
            let _ = sink.send(Bytes::from_owner(owner)).await;
            assert!(dropped.load(Ordering::SeqCst));
        });

        // 3. Stale handles cannot change the checkpoint audit. A storage fork keeps
        //    durable bytes and resets the fault configuration and DNS.
        let ((stale_sink, stale_blob), checkpoint) =
            Runner::seeded(23).orchestrate_and_recover(|world| async move {
                let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 20));
                let host_a = world.host(ip_a);
                host_a.context().storage().set_config(FaultConfig {
                    open_rate: Some(probability!(0.0)),
                    ..FaultConfig::in_call_order()
                });
                let ctx_a = host_a.context();
                host_a.resolver_register("svc", Some(vec![ip_a]));
                let (blob, _) = ctx_a.open("p", b"k").await.unwrap();
                blob.write_at(0, b"saved", WriteOptions::SYNC)
                    .await
                    .unwrap();
                let mut l = ctx_a.bind(SocketAddr::new(ip_a, 9300)).await.unwrap();
                let (sink, _stream) = world
                    .host(IpAddr::V4(Ipv4Addr::LOCALHOST))
                    .context()
                    .dial(SocketAddr::new(ip_a, 9300))
                    .await
                    .unwrap();
                let _ = l.accept().await.unwrap();
                host_a
                    .context()
                    .storage()
                    .set_open_rate(Some(probability!(1.0)));
                (sink, blob)
            });
        let digest_before = checkpoint.auditor().state();
        let mut stale_sink = stale_sink;
        let _ = stale_sink.send(IoBuf::from(b"late")).now_or_never();
        let _ = stale_blob
            .write_at(0, b"late", WriteOptions::SYNC)
            .now_or_never();
        assert_eq!(checkpoint.auditor().state(), digest_before);

        checkpoint.fork_storage().orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 20));
            let host_a = world.host(ip_a);
            let ctx_a = host_a.context();

            // Fault config was reset to default (open_rate is not 1.0) and DNS was cleared.
            let (blob, len) = ctx_a.open("p", b"k").await.unwrap();
            assert_eq!(len, 5);
            assert_eq!(
                blob.read_at(0, 5, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"saved"
            );
            assert!(ctx_a.resolve("svc").await.is_err());
        });
    }

    #[test]
    #[should_panic(expected = "cannot crash host from within its own task")]
    fn test_multihead_self_crash_panics_cleanly_without_teardown_double_panic() {
        Runner::seeded(31).orchestrate(|world| async move {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 1));
            let host = world.host(ip);
            let ctx = host.context();
            let handle = ctx.child("self_crash").spawn(move |_| async move {
                host.crash();
            });
            let _ = handle.await;
        });
    }

    #[test]
    fn test_multihead_teardown_revokes_handles_and_preserves_dormant_hosts() {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 11));

        // 1. Teardown must discard a deferred SYNC write that has yet to take effect.
        type DeferredWrite = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;
        struct TeardownProbe {
            deferred: Option<DeferredWrite>,
            closed: Arc<AtomicBool>,
        }
        impl Drop for TeardownProbe {
            fn drop(&mut self) {
                if let Some(mut fut) = self.deferred.take() {
                    let res = fut.as_mut().now_or_never().unwrap();
                    self.closed
                        .store(matches!(res, Err(Error::Closed)), Ordering::SeqCst);
                }
            }
        }
        let closed = Arc::new(AtomicBool::new(false));
        let (_, cp) = Runner::seeded(37).orchestrate_and_recover({
            let closed = closed.clone();
            move |world| async move {
                let host_a = world.host(ip_a);
                host_a.context().storage().set_config(FaultConfig {
                    reorder_rate: probability!(0.99),
                    ..FaultConfig::in_call_order()
                });
                let host_b = world.host(ip_b);
                let ctx_a = host_a.context();
                let (blob, _) = ctx_a.open("p", b"sync").await.unwrap();
                let mut deferred: Pin<Box<dyn Future<Output = Result<(), Error>> + Send>> =
                    Box::pin(async move {
                        blob.write_at(0, IoBuf::from(b"late"), WriteOptions::SYNC)
                            .await
                    });
                assert!(deferred.as_mut().now_or_never().is_none());
                host_a
                    .context()
                    .storage()
                    .set_reorder_rate(probability!(0.0));
                let (parked_tx, parked_rx) = oneshot::channel();
                let probe = TeardownProbe {
                    deferred: Some(deferred),
                    closed,
                };
                let _t = host_b.context().child("holder").spawn(move |_| async move {
                    let _probe = probe;
                    let _ = parked_tx.send(());
                    pending::<()>().await;
                });
                parked_rx.await.unwrap();
            }
        });
        assert!(closed.load(Ordering::SeqCst));
        assert_eq!(cp.hosts(), vec![ip_a, ip_b]);

        // 2. Dropping the last alarm waker cannot change the saved network or DNS.
        struct SleepDropMutator {
            oracle: network::Oracle,
            host_a: Host,
            ip_a: IpAddr,
            ip_b: IpAddr,
            ran: Arc<AtomicBool>,
        }
        impl futures::task::ArcWake for SleepDropMutator {
            fn wake_by_ref(_: &Arc<Self>) {}
        }
        impl Drop for SleepDropMutator {
            fn drop(&mut self) {
                self.ran.store(true, Ordering::SeqCst);
                self.oracle.partition(self.ip_a, self.ip_b);
                self.host_a
                    .resolver_register("teardown", Some(vec![self.ip_a]));
            }
        }
        let sleep_drop_ran = Arc::new(AtomicBool::new(false));
        let (_, cp_alarm) = Runner::seeded(39).orchestrate_and_recover({
            let sleep_drop_ran = sleep_drop_ran.clone();
            move |world| async move {
                let host_a = world.host(ip_a);
                let _host_b = world.host(ip_b);
                let oracle = world.network();
                let w = futures::task::waker(Arc::new(SleepDropMutator {
                    oracle,
                    host_a,
                    ip_a,
                    ip_b,
                    ran: sleep_drop_ran,
                }));
                let mut cx = std::task::Context::from_waker(&w);
                let mut sleep_fut = Box::pin(world.sleep(Duration::from_secs(60)));
                assert!(sleep_fut.as_mut().poll(&mut cx).is_pending());

                // Drop both the sleep future and local waker so the alarm heap owns the last ref.
                drop(sleep_fut);
                drop(w);
            }
        });
        assert!(sleep_drop_ran.load(Ordering::SeqCst));
        Runner::from(cp_alarm).orchestrate(|world| async move {
            let host_a = world.host(ip_a);
            let host_b = world.host(ip_b);
            let mut lb = host_b
                .context()
                .bind(SocketAddr::new(ip_b, 9101))
                .await
                .unwrap();
            let (s, _) = host_a
                .context()
                .dial(SocketAddr::new(ip_b, 9101))
                .await
                .unwrap();
            let _ = lb.accept().await.unwrap();
            drop(s);
            assert!(host_a.context().resolve("teardown").await.is_err());
        });

        // 3. Only the owner can bind its address, even before it reactivates.
        Runner::from(cp).orchestrate(|world| async move {
            assert_eq!(world.hosts(), vec![ip_a, ip_b]);
            assert!(matches!(
                world
                    .host(ip_b)
                    .context()
                    .bind(SocketAddr::new(ip_a, 9000))
                    .await,
                Err(Error::BindFailed)
            ));
            let host_a = world.host(ip_a);
            let (blob, len) = host_a.context().open("p", b"sync").await.unwrap();
            assert_eq!(len, 0);
            drop(blob);
        });
    }
}
