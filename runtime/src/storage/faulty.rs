//! A storage wrapper that injects deterministic faults for testing crash recovery.

use super::memory;
use crate::{
    BlobVersion, Error, Handle, IoBufs, IoBufsMut, ReadOptions, SyncCompletion, WriteOptions,
    deterministic::{BoxDynRng, Revocation},
    utils::panics::Panics,
};
use bytes::Buf;
use commonware_utils::{
    Probability, probability,
    sync::{AsyncMutex, AsyncMutexGuard, Mutex, RwLock},
};
use futures::{FutureExt as _, future::BoxFuture};
use rand::RngExt as _;
use std::{
    collections::BTreeMap,
    future::poll_fn,
    io::Error as IoError,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
};

/// Operation types for fault injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Open,
    Read,
    Sync,
    Remove,
    Scan,
}

/// Selects how submitted bytes are retained from a write.
///
/// Per the [crate::Blob] durability contract, both modes leave bytes outside the written
/// range untouched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PartialWriteMode {
    /// Retain bytes from the beginning of the write until the first omitted byte.
    Prefix,

    /// Independently select each submitted byte for retention.
    Subset,
}

/// Fault configuration for `write_at` operations and byte retention from failed writes or
/// successful unsynchronized writes when a crash is simulated. Reopening a blob retires its
/// pending crash outcomes after either making the previous open's unsynced mutations durable or
/// discarding them (see [Config::reopen_flush_rate]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WriteConfig {
    /// Probability that a non-empty `write_at` returns an injected failure. An empty write, or one
    /// that ends past the largest file offset, is never faulted and draws nothing from the fault
    /// RNG.
    pub failure_rate: Probability,

    /// Probability used by the selected mode when retaining submitted bytes.
    pub retention_rate: Probability,

    /// Arrangement of bytes retained by the simulated storage device.
    pub mode: PartialWriteMode,
}

#[cfg(feature = "arbitrary")]
const WRITE_CONFIG_RATE_STEPS: u16 = 101;
#[cfg(feature = "arbitrary")]
const WRITE_CONFIG_RATE_PAIRS: u16 = WRITE_CONFIG_RATE_STEPS * WRITE_CONFIG_RATE_STEPS;
#[cfg(feature = "arbitrary")]
const WRITE_CONFIG_CELLS: u16 = WRITE_CONFIG_RATE_PAIRS * 2;

#[cfg(feature = "arbitrary")]
fn write_config_from_cell(cell: u16) -> WriteConfig {
    let rates = cell % WRITE_CONFIG_RATE_PAIRS;
    let failure = rates % WRITE_CONFIG_RATE_STEPS;
    let retention = rates / WRITE_CONFIG_RATE_STEPS;
    WriteConfig {
        failure_rate: Probability::new(u64::from(failure), 100).unwrap(),
        retention_rate: Probability::new(u64::from(retention), 100).unwrap(),
        mode: if cell < WRITE_CONFIG_RATE_PAIRS {
            PartialWriteMode::Prefix
        } else {
            PartialWriteMode::Subset
        },
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for WriteConfig {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(write_config_from_cell(
            u.int_in_range(0..=WRITE_CONFIG_CELLS - 1)?,
        ))
    }

    fn size_hint(_: usize) -> (usize, Option<usize>) {
        (2, Some(2))
    }
}

/// Fault configuration for `resize` operations and partial failure behavior.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResizeConfig {
    /// Probability that `resize` returns an injected failure, also used independently as the
    /// probability that a successful unsynchronized resize survives a simulated crash. Reopening
    /// the blob retires that outcome after applying [Config::reopen_flush_rate]. A length past the
    /// largest file offset is never faulted and draws nothing from the fault RNG.
    pub failure_rate: Probability,

    /// Probability that an injected failure resizes to an intermediate size rather than leaving
    /// the size unchanged.
    pub partial_rate: Probability,
}

/// Rate at which [Config::default] passes over a pending mutation, see [Config::reorder_rate].
const DEFAULT_REORDER_RATE: Probability = probability!(0.5);

/// Rate at which [Config::default] makes a dropped open's unsynced mutations durable when the
/// blob opens again, see [Config::reopen_flush_rate].
const DEFAULT_REOPEN_FLUSH_RATE: Probability = probability!(0.5);

/// Configuration for deterministic storage fault injection and for the order in which storage
/// mutations take effect.
///
/// Injected failures return [Error::Io] for every operation, including `sync`, `start_sync`, and
/// `resize`. [Config::default] injects no faults, reorders pending mutations, and makes a dropped
/// open's unsynced mutations durable on the next open half of the time, as the io_uring and Tokio
/// backends may. Neither is a fault, so replacing the configuration with [Config::default] to
/// clear faults keeps them.
#[derive(Clone, Debug)]
pub struct Config {
    /// Failure rate for `open_versioned` operations.
    pub open_rate: Option<Probability>,

    /// Failure rate for non-empty reads. An empty read, or one that ends past the largest file
    /// offset, is never faulted and draws nothing from the fault RNG. A non-empty read past that
    /// offset returns [Error::OffsetOverflow]. An empty read does so only if its start overflows
    /// `u64` once the header is added. A faulted read returns the injected error even if its range
    /// ends past the end of the blob.
    pub read_rate: Option<Probability>,

    /// Failure and byte-retention configuration for `write_at` operations.
    pub write_rate: Option<WriteConfig>,

    /// Failure rate for `sync` and `start_sync` operations. Injected failures return [Error::Io].
    pub sync_rate: Option<Probability>,

    /// Failure and partial-failure configuration for `resize` operations. Injected failures return
    /// [Error::Io].
    pub resize_rate: Option<ResizeConfig>,

    /// Failure rate for `remove` operations.
    pub remove_rate: Option<Probability>,

    /// Failure rate for `scan` operations.
    pub scan_rate: Option<Probability>,

    /// Probability that a pending `write_at` or `resize` is passed over each time it could
    /// take effect, one half by default.
    ///
    /// A nonzero rate models the [crate::Blob] contract as the io_uring and Tokio backends exercise
    /// it on in-memory storage. A wrapped blob that can suspend applies mutations in call order.
    /// Reads, syncs, opens, removes, and scans are never deferred. A deferred mutation is accepted
    /// on its first poll with the fault policy active at that call and takes effect at a later
    /// point chosen from the shared RNG: a poll of its own future, or a later storage call that
    /// drives pending mutations. Concurrent pending mutations therefore take effect in any order,
    /// and dropping a mutation's future does not cancel it. A concurrent read sees each pending
    /// mutation monotonically, either before or after it takes effect. A mutation's future
    /// completes only once it has taken effect. Opening a blob first applies every mutation still
    /// pending on its previous open, and a simulated crash discards mutations that have not taken
    /// effect. Each deferred poll yields an executor tick, which advances simulated time in large
    /// write loops. Zero applies mutations on their first poll, in call order.
    ///
    /// Must be less than one, or a pending mutation never takes effect.
    pub reorder_rate: Probability,

    /// Probability that opening a blob again makes the unsynced mutations of its previous open
    /// durable, one half by default.
    ///
    /// Applies through [crate::deterministic::Context], which tracks exclusive logical opens. The
    /// io_uring and Tokio backends flush a dropped open when the blob is next opened, so its
    /// unsynced writes and resizes stay readable and survive a later crash. The [crate::Blob]
    /// contract also lets a dropped open's unsynced mutations be discarded, which is what the
    /// open sees otherwise. Either way, the open's mutations land together: none of them is torn
    /// by the reopen. Zero always discards them and one always keeps them.
    pub reopen_flush_rate: Probability,
}

impl Default for Config {
    fn default() -> Self {
        Self::with_rates(DEFAULT_REORDER_RATE, DEFAULT_REOPEN_FLUSH_RATE)
    }
}

impl Config {
    /// Get the failure rate for an operation type.
    fn rate_for(&self, op: Op) -> Probability {
        match op {
            Op::Open => self.open_rate,
            Op::Read => self.read_rate,
            Op::Sync => self.sync_rate,
            Op::Remove => self.remove_rate,
            Op::Scan => self.scan_rate,
        }
        .unwrap_or(probability!(0.0))
    }

    /// Set the open failure rate.
    pub const fn open(mut self, rate: Probability) -> Self {
        self.open_rate = Some(rate);
        self
    }

    /// Set the read failure rate.
    pub const fn read(mut self, rate: Probability) -> Self {
        self.read_rate = Some(rate);
        self
    }

    /// Set the write fault configuration.
    pub const fn write(mut self, config: WriteConfig) -> Self {
        self.write_rate = Some(config);
        self
    }

    /// Set the sync failure rate.
    pub const fn sync(mut self, rate: Probability) -> Self {
        self.sync_rate = Some(rate);
        self
    }

    /// Set the resize fault configuration.
    pub const fn resize(mut self, config: ResizeConfig) -> Self {
        self.resize_rate = Some(config);
        self
    }

    /// Set the remove failure rate.
    pub const fn remove(mut self, rate: Probability) -> Self {
        self.remove_rate = Some(rate);
        self
    }

    /// Set the scan failure rate.
    pub const fn scan(mut self, rate: Probability) -> Self {
        self.scan_rate = Some(rate);
        self
    }

    const fn with_rates(reorder_rate: Probability, reopen_flush_rate: Probability) -> Self {
        Self {
            open_rate: None,
            read_rate: None,
            write_rate: None,
            sync_rate: None,
            resize_rate: None,
            remove_rate: None,
            scan_rate: None,
            reorder_rate,
            reopen_flush_rate,
        }
    }

    /// No faults, with every mutation taking effect when it is first polled, in call order, and a
    /// dropped open's unsynced mutations discarded when the blob opens again.
    ///
    /// The real backends promise neither. Use it only for tests that pin a single outcome, such as
    /// storage format conformance, rather than the behavior of a backend.
    pub const fn in_call_order() -> Self {
        Self::with_rates(probability!(0.0), probability!(0.0))
    }

    #[track_caller]
    pub(crate) const fn check_reorder_rate(rate: Probability) {
        assert!(!rate.is_one(), "storage reorder rate must be less than one");
    }

    /// Set the rate at which pending mutations are passed over, zero to apply them in call
    /// order. See [`Self::reorder_rate`].
    ///
    /// # Panics
    ///
    /// Panics if the rate is one, which would defer every mutation forever.
    #[track_caller]
    pub const fn reorder(mut self, rate: Probability) -> Self {
        Self::check_reorder_rate(rate);
        self.reorder_rate = rate;
        self
    }

    /// Set the rate at which reopening a blob makes its previous open's unsynced mutations
    /// durable. See [`Self::reopen_flush_rate`].
    pub const fn reopen_flush(mut self, rate: Probability) -> Self {
        self.reopen_flush_rate = rate;
        self
    }

    /// The reorder rate, if mutations are deferred at all. Panics on a rate of one, which would
    /// leave every mutation pending forever.
    const fn deferral(&self) -> Option<Probability> {
        let rate = self.reorder_rate;
        if rate.is_zero() {
            return None;
        }
        Self::check_reorder_rate(rate);
        Some(rate)
    }
}

/// A blob the injector can wrap.
///
/// The wrapped blob owns its limits and its scheduling, so the injector asks it for both.
pub(crate) trait Faultable: crate::Blob {
    /// Whether every operation completes on its first poll.
    ///
    /// Only then can mutations be deferred and reordered (see [Config::reorder_rate]) and a started
    /// sync settle before its handle is returned.
    const COMPLETES_IN_ONE_POLL: bool;

    /// Fail as a read of the `len` bytes at `offset` would if the blob cannot hold that range.
    fn check_read(&self, offset: u64, len: usize) -> Result<(), Error>;

    /// Fail as a write of `len` bytes at `offset` would if the blob cannot hold that range.
    fn check_write(&self, offset: u64, len: u64) -> Result<(), Error>;

    /// Fail as a resize to `len` bytes would if the blob cannot hold that many.
    fn check_resize(&self, len: u64) -> Result<(), Error>;
}

/// Shared fault injection context.
#[derive(Clone)]
struct Injector {
    rng: Arc<Mutex<BoxDynRng>>,
    config: Arc<RwLock<Config>>,
    /// The logical open registry and mutation queue share the host's revocation flag.
    revoked: Option<Arc<Revocation>>,
}

/// An issued mutation or durability cut whose crash outcome remains unresolved.
enum PendingMutation<B> {
    /// A write fragment whose `selection_offset` maps it into one issued write's shared byte
    /// selection.
    Write {
        generation: Arc<FileGeneration>,
        blob: Arc<B>,
        offset: u64,
        bufs: IoBufs,
        retention: Arc<PendingWriteRetention>,
        selection_offset: usize,
    },
    /// A successful resize already selected to survive a simulated crash.
    Resize {
        generation: Arc<FileGeneration>,
        blob: Arc<B>,
        len: u64,
    },
    /// A full-sync cut whose completion determines whether earlier mutations remain pending.
    Sync { sync: Arc<PendingSync> },
}

/// One initiated full sync owns its durability cut and is observed by both its caller and crash
/// replay bookkeeping.
struct PendingSync {
    generation: Arc<FileGeneration>,
    completion: SyncCompletion,
}

/// Retention choices belong to the issued write and are shared by fragments created by later
/// durability barriers.
struct PendingWriteRetention {
    policy: (PartialWriteMode, Probability),
    len: usize,
    selected: OnceLock<Vec<bool>>,
}

impl PendingWriteRetention {
    const fn new(policy: (PartialWriteMode, Probability), len: usize) -> Self {
        Self {
            policy,
            len,
            selected: OnceLock::new(),
        }
    }
}

impl<B> PendingMutation<B> {
    fn generation(&self) -> &Arc<FileGeneration> {
        match self {
            Self::Write { generation, .. } | Self::Resize { generation, .. } => generation,
            Self::Sync { sync } => &sync.generation,
        }
    }
}

/// Unresolved entries in application order within each file generation.
type PendingMutations<B> = Arc<Mutex<Vec<PendingMutation<B>>>>;

/// Caller-owned bytes and unapplied operations held until crash cleanup can run destructors.
#[derive(Default)]
pub(crate) struct CrashBuffers {
    writes: Vec<IoBufs>,
    accepted: Vec<Accepted>,
}

/// Evidence detached from the fault model. Callers release namespace locks and the mutation guard
/// before dropping it.
pub(crate) struct Retired<B> {
    mutations: Vec<PendingMutation<B>>,
    accepted: Vec<Accepted>,
}

impl<B> Default for Retired<B> {
    fn default() -> Self {
        Self {
            mutations: Vec::new(),
            accepted: Vec::new(),
        }
    }
}

/// Identifies a file by partition and name.
type FileKey = (String, Vec<u8>);

/// Identifies one live file generation and serializes its mutations across handles.
struct FileGeneration {
    mutation: AsyncMutex<()>,
}

impl FileGeneration {
    fn new() -> Self {
        Self {
            mutation: AsyncMutex::new(()),
        }
    }
}

/// Tracks the generation shared by existing handles and unresolved mutations for each file.
type FileGenerations = Arc<Mutex<BTreeMap<FileKey, Weak<FileGeneration>>>>;

type MutationWork = BoxFuture<'static, (Result<(), Error>, Vec<IoBufs>)>;

/// A `write_at` or `resize` accepted on its first poll that may not have taken effect yet
/// (see [`Config::reorder_rate`]). It stays accepted when its future is dropped.
struct Accepted {
    /// File generation the mutation targets, isolating removed incarnations that share a name.
    generation: Arc<FileGeneration>,
    work: MutationWork,
    /// The queue owns the work. Its caller needs only the result, even after a crash.
    result: Arc<OnceLock<Result<(), Error>>>,
    /// Keep retired byte owners until the driver releases its storage locks.
    retired: Vec<IoBufs>,
}

/// One queue serializes fault selection and application for a host's memory blobs.
/// A crash drains it after revoking the host and waiting for namespace transactions.
type AcceptedMutations = Arc<Mutex<Vec<Accepted>>>;

/// Drive pending mutations: every one on `only`'s generation when given, otherwise each with
/// probability one minus the reorder rate. Draws nothing from the RNG while none is pending.
///
/// Returns completed mutations so callers that hold namespace locks drop their buffer owners
/// only after releasing those locks.
#[must_use]
fn settle(
    pending: &mut Vec<Accepted>,
    ctx: &Injector,
    only: Option<&Arc<FileGeneration>>,
) -> Vec<Accepted> {
    if pending.is_empty() {
        return Vec::new();
    }

    // Mutations left pending after reordering is disabled take effect at once.
    let rate = ctx.policy(Config::deferral);
    let mut due: Vec<_> = pending
        .iter_mut()
        .filter(|mutation| {
            // A later mutation can unwind before completed entries leave the queue.
            mutation.result.get().is_none()
                && only.map_or_else(
                    || rate.is_none_or(|rate| !ctx.roll(rate)),
                    |generation| Arc::ptr_eq(&mutation.generation, generation),
                )
        })
        .collect();

    // Shuffle when multiple mutations become due together while reordering is active so reopen
    // and multi-mutation settles do not always land in acceptance order.
    if due.len() > 1 && rate.is_some() {
        let mut rng = ctx.rng.lock();
        for index in (1..due.len()).rev() {
            due.swap(index, rng.random_range(0..=index));
        }
    }

    // A deferred mutation completes in one poll. A reopen must settle this entire generation.
    for mutation in due {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            mutation
                .work
                .poll_unpin(&mut Context::from_waker(Waker::noop()))
        }));
        match outcome {
            Ok(Poll::Ready((result, retired))) => {
                mutation.retired.extend(retired);
                mutation
                    .result
                    .set(result)
                    .expect("a mutation completes once");
            }
            Ok(Poll::Pending) => assert!(
                only.is_none(),
                "a pending mutation must apply before its blob opens again"
            ),
            Err(panic) => {
                // A different caller can drive this queue after catching the failure.
                // Never poll a future again once it has unwound.
                let _ = mutation.result.set(Err(Error::Closed));
                resume_unwind(panic);
            }
        }
    }

    // Move completed work out before releasing its buffer owners.
    pending
        .extract_if(.., |entry| entry.result.get().is_some())
        .collect()
}

fn clear_pending<B>(
    pending: &PendingMutations<B>,
    generations: &[Arc<FileGeneration>],
) -> Retired<B> {
    let mut pending = pending.lock();
    let retired = pending
        .extract_if(.., |mutation| {
            generations
                .iter()
                .any(|generation| Arc::ptr_eq(mutation.generation(), generation))
        })
        .collect();
    Retired {
        mutations: retired,
        accepted: Vec::new(),
    }
}

/// A successful full sync retires mutations issued before it while preserving later crash debt.
fn resolve_pending_sync<B>(
    pending: &PendingMutations<B>,
    sync: &Arc<PendingSync>,
    succeeded: bool,
) {
    let mut pending = pending.lock();
    let Some(cut) = pending.iter().position(
        |mutation| matches!(mutation, PendingMutation::Sync { sync: candidate, .. } if Arc::ptr_eq(candidate, sync)),
    ) else {
        return;
    };
    let mut index = 0;
    let retired: Vec<_> = pending.extract_if(.., |mutation| {
        let is_target = matches!(mutation, PendingMutation::Sync { sync: candidate, .. } if Arc::ptr_eq(candidate, sync));
        let retire = is_target
            || (succeeded
                && index < cut
                && Arc::ptr_eq(mutation.generation(), &sync.generation));
        index += 1;
        retire
    }).collect();
    drop(pending);
    drop(retired);
}

impl Injector {
    fn policy<T>(&self, read: impl FnOnce(&Config) -> T) -> T {
        read(&self.config.read())
    }

    /// Memory operations settle earlier mutations and sample faults in one transaction.
    /// Drop settled buffers after releasing the lock. Their owners can crash the host.
    ///
    /// ```text
    /// admit -> settle -> sample -> apply -> unlock -> drop buffers
    /// ```
    async fn apply<T>(
        &self,
        accepted: &AcceptedMutations,
        op: Option<Op>,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        // Sample the fault only after admission and settlement.
        let checked_work = || {
            if op.is_some_and(|op| self.should_fail(op)) {
                return Err(injected_io_error());
            }
            Ok(work)
        };

        // Keep completed work alive until both the operation and its lock are gone.
        let _retired;
        if let Some(revoked) = &self.revoked {
            let mut queue = accepted.lock();
            revoked.check()?;
            _retired = settle(&mut queue, self, None);
            return checked_work()?
                .now_or_never()
                .expect("memory I/O completes in one poll");
        }

        // A generic backing store may suspend during I/O.
        _retired = settle(&mut accepted.lock(), self, None);
        checked_work()?.await
    }

    /// Check if a fault should be injected for the given operation.
    fn should_fail(&self, op: Op) -> bool {
        self.roll(self.policy(|config| config.rate_for(op)))
    }

    /// Snapshot the write and sync fault policies active when a write is issued.
    fn write_policy(&self) -> (Option<WriteConfig>, Option<Probability>) {
        self.policy(|config| (config.write_rate, config.sync_rate))
    }

    /// Snapshot the resize fault policy active when a resize is issued.
    fn resize_policy(&self) -> Option<ResizeConfig> {
        self.policy(|config| config.resize_rate)
    }

    /// Check if a write fault should be injected under a snapshotted write policy.
    fn check_write_fault(
        &self,
        policy: Option<WriteConfig>,
    ) -> (bool, Option<(PartialWriteMode, Probability)>) {
        let Some(config) = policy else {
            return (false, None);
        };
        let fail = self.roll(config.failure_rate);
        let retention =
            (!config.retention_rate.is_zero()).then_some((config.mode, config.retention_rate));
        (fail, retention)
    }

    /// Check if a resize fault should be injected and snapshot its crash outcome under a
    /// snapshotted resize policy.
    fn check_resize_fault(&self, policy: Option<ResizeConfig>) -> (bool, Probability, bool) {
        let Some(resize_config) = policy else {
            return (false, probability!(0.0), false);
        };
        let fail = self.roll(resize_config.failure_rate);
        let retain = !fail && self.roll(resize_config.failure_rate);
        (fail, resize_config.partial_rate, retain)
    }

    /// Check if an event should occur based on a probability rate.
    fn roll(&self, rate: Probability) -> bool {
        rate.sample(&mut **self.rng.lock())
    }

    /// Generate a random value strictly between `from` and `to`, or None if not possible.
    fn random_between(&self, from: u64, to: u64) -> Option<u64> {
        if from == to {
            return None;
        }
        let (min, max) = if from < to { (from, to) } else { (to, from) };
        if max - min <= 1 {
            return None;
        }
        Some(self.rng.lock().random_range(min + 1..max))
    }

    /// Select retained byte positions according to a snapshotted write policy.
    fn retained_bytes(
        &self,
        len: usize,
        (mode, retention_rate): (PartialWriteMode, Probability),
    ) -> Vec<bool> {
        let mut rng = self.rng.lock();
        match mode {
            PartialWriteMode::Prefix => {
                let mut positions = vec![false; len];
                let retained = (0..len)
                    .take_while(|_| retention_rate.sample(&mut **rng))
                    .count();
                positions[..retained].fill(true);
                positions
            }
            PartialWriteMode::Subset => (0..len)
                .map(|_| retention_rate.sample(&mut **rng))
                .collect(),
        }
    }

    /// Try to generate a partial operation target. Returns Some if both the rate
    /// check passes and an intermediate value exists between `from` and `to`.
    fn try_partial(&self, rate: Probability, from: u64, to: u64) -> Option<u64> {
        if self.roll(rate) {
            self.random_between(from, to)
        } else {
            None
        }
    }
}

/// A storage wrapper that injects deterministic faults based on configuration.
///
/// Uses a shared RNG for determinism. Names are validated before sampling faults, and the wrapped
/// blob validates its own bounds before any fault or partial mutation.
#[derive(Clone)]
pub struct Storage<S: crate::Storage> {
    inner: S,
    ctx: Injector,
    pending: PendingMutations<S::Blob>,
    generations: FileGenerations,
    accepted: AcceptedMutations,
}

impl<S: crate::Storage> Storage<S> {
    /// Create a new faulty storage wrapper.
    pub fn new(inner: S, rng: Arc<Mutex<BoxDynRng>>, config: Arc<RwLock<Config>>) -> Self {
        Self {
            inner,
            ctx: Injector {
                rng,
                config,
                revoked: None,
            },
            pending: Arc::new(Mutex::new(Vec::new())),
            generations: Arc::new(Mutex::new(BTreeMap::new())),
            accepted: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Get a reference to the inner storage.
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    pub(crate) const fn config(&self) -> &Arc<RwLock<Config>> {
        &self.ctx.config
    }

    /// Associates an open blob with the current generation for its file.
    fn wrap_blob(&self, partition: &str, name: &[u8], inner: S::Blob, size: u64) -> Blob<S::Blob> {
        let key = (partition.to_string(), name.to_vec());
        let generation = {
            let mut generations = self.generations.lock();
            generations
                .get(&key)
                .and_then(Weak::upgrade)
                .unwrap_or_else(|| {
                    let generation = Arc::new(FileGeneration::new());
                    generations.insert(key.clone(), Arc::downgrade(&generation));
                    generation
                })
        };
        Blob {
            inner: Arc::new(inner),
            ctx: self.ctx.clone(),
            pending: self.pending.clone(),
            generation,
            size: Arc::new(AtomicU64::new(size)),
            accepted: self.accepted.clone(),
        }
    }

    /// Retires generations and pending mutations for one file or an entire partition.
    fn retire_names(&self, partition: &str, name: Option<&[u8]>) -> Retired<S::Blob> {
        let retired = {
            let mut generations = self.generations.lock();
            match name {
                Some(name) => generations
                    .remove(&(partition.to_string(), name.to_vec()))
                    .and_then(|generation| generation.upgrade())
                    .into_iter()
                    .collect::<Vec<_>>(),
                None => generations
                    .extract_if(.., |(candidate, _), _| candidate == partition)
                    .filter_map(|(_, generation)| generation.upgrade())
                    .collect(),
            }
        };
        clear_pending(&self.pending, &retired)
    }

    /// Open a blob without driving pending mutations. Callers that already settled the previous
    /// open (or rejected a duplicate live open) use this so deferred buffer owners never drop
    /// while a namespace registry lock is held.
    pub(crate) async fn open_versioned_unsettled(
        &self,
        partition: &str,
        name: &[u8],
        versions: std::ops::RangeInclusive<BlobVersion>,
        mode: crate::BlobMode,
    ) -> Result<(Blob<S::Blob>, u64, BlobVersion), Error> {
        super::validate_names(partition, Some(name))?;
        if self.ctx.should_fail(Op::Open) {
            return Err(injected_io_error().into());
        }
        let (blob, len, blob_version) = self
            .inner
            .open_with_mode(partition, name, versions, mode)
            .await?;
        Ok((
            self.wrap_blob(partition, name, blob, len),
            len,
            blob_version,
        ))
    }

    /// Retire the removed file's crash evidence and any settled deferred mutations into
    /// `retired`, without destroying their byte owners before the caller releases its locks.
    pub(crate) async fn remove_retired(
        &self,
        partition: &str,
        name: Option<&[u8]>,
        retired: &mut Retired<S::Blob>,
    ) -> Result<(), Error> {
        super::validate_names(partition, name)?;
        retired.accepted = settle(&mut self.accepted.lock(), &self.ctx, None);
        if self.ctx.should_fail(Op::Remove) {
            return Err(injected_io_error().into());
        }
        self.inner.remove(partition, name).await?;
        retired.mutations = self.retire_names(partition, name).mutations;
        Ok(())
    }
}

impl Storage<crate::storage::memory::Storage> {
    pub(crate) fn with_revocation(mut self, revoked: Arc<Revocation>) -> Self {
        self.ctx.revoked = Some(revoked);
        self
    }

    /// Retire crash evidence excluded from the durable snapshot admitted by a successful open.
    /// The caller holds the logical namespace guard through admission and retirement.
    pub(crate) fn admit(&self, partition: &str, name: &[u8]) -> Retired<memory::Blob> {
        let generation = self
            .generations
            .lock()
            .get(&(partition.to_owned(), name.to_vec()))
            .and_then(Weak::upgrade)
            .expect("an admitted blob retains its file generation");
        self.inner.admit_open(partition, name);
        clear_pending(&self.pending, std::slice::from_ref(&generation))
    }

    /// Settle the previous open of a blob that is about to open again, while no handle of it is
    /// alive. Its pending mutations take effect first. Then its unsynced mutations become durable
    /// at the configured [Config::reopen_flush_rate], which also retires their crash evidence as
    /// a sync would, or are left to be discarded by the open.
    pub(crate) fn settle_reopen(
        &self,
        partition: &str,
        name: &[u8],
        retired: &mut Retired<memory::Blob>,
    ) {
        // The caller holds these owners past the namespace lock even if the flush draw panics.
        let key = (partition.to_owned(), name.to_vec());
        let generation = self.generations.lock().get(&key).and_then(Weak::upgrade);
        retired.accepted = generation
            .as_ref()
            .map(|generation| settle(&mut self.accepted.lock(), &self.ctx, Some(generation)))
            .unwrap_or_default();

        // Host start_sync retires durable mutations before it returns a handle.
        // Only unsynced writes and resizes can remain for this generation.
        debug_assert!(self.ctx.revoked.is_some());
        let has_evidence = generation.as_ref().is_some_and(|generation| {
            self.pending
                .lock()
                .iter()
                .rev()
                .any(|mutation| Arc::ptr_eq(mutation.generation(), generation))
        });
        let rate = self.ctx.policy(|c| c.reopen_flush_rate);
        if self
            .inner
            .flush_previous_open(partition, name, has_evidence, || self.ctx.roll(rate))
        {
            retired.mutations = clear_pending(&self.pending, generation.as_slice()).mutations;
        }
    }

    /// Settle memory in application order. Keep every byte owner alive until replay
    /// finishes so a destructor cannot interrupt the remaining writes.
    pub(crate) fn replay(&self, buffers: &mut CrashBuffers) -> Result<(), Error> {
        // Close unapplied work before any caller can observe the saved image.
        buffers.accepted = std::mem::take(&mut *self.accepted.lock());
        for entry in &buffers.accepted {
            let _ = entry.result.set(Err(Error::Closed));
        }

        // Memory sync retires its writes at admission. Only asynchronous backends
        // can leave a sync marker in the queue.
        let mutations = std::mem::take(&mut *self.pending.lock());

        // Consume each record so its selection map dies with the last fragment.
        // The original byte owners can reenter the runtime and must outlive replay.
        let mut draws = Panics::default();
        for mutation in mutations {
            match mutation {
                PendingMutation::Write {
                    blob,
                    offset,
                    bufs,
                    retention,
                    selection_offset,
                    ..
                } => {
                    let selected = retention.selected.get_or_init(|| {
                        // A retained resize can truncate a later synchronized write. Even
                        // if a draw fails, replay every byte with unconditional retention.
                        //
                        //   resize(0) -> optional bytes -> synchronized suffix
                        //      keep       draw fails         restore
                        if !draws.failed()
                            && let Some(mask) = draws.capture(|| {
                                self.ctx.retained_bytes(retention.len, retention.policy)
                            })
                        {
                            return mask;
                        }
                        vec![retention.policy.1.is_one(); retention.len]
                    });
                    let selection_end = selection_offset
                        .checked_add(bufs.remaining())
                        .expect("a pending-write fragment stays within its selection");
                    let mut retained = selected[selection_offset..selection_end].iter().copied();
                    blob.retain_crash_write(offset, &bufs, || {
                        retained
                            .next()
                            .expect("the retention policy covers every submitted byte")
                    })?;
                    buffers.writes.push(bufs);
                }
                PendingMutation::Resize { blob, len, .. } => {
                    blob.retain_crash_resize(len)?;
                }
                PendingMutation::Sync { .. } => unreachable!("memory sync completes at admission"),
            }
        }

        // A caught failure can be followed immediately by a restart.
        draws.resume();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn crash(&self) -> Result<CrashBuffers, Error> {
        let mut buffers = CrashBuffers::default();
        self.replay(&mut buffers)?;
        Ok(buffers)
    }
}

/// Create an IoError for injected faults.
fn injected_io_error() -> IoError {
    IoError::other("injected storage fault")
}

impl<S: crate::Storage<Blob: Faultable>> crate::Storage for Storage<S> {
    type Blob = Blob<S::Blob>;

    async fn open_with_mode(
        &self,
        partition: &str,
        name: &[u8],
        versions: std::ops::RangeInclusive<BlobVersion>,
        mode: crate::BlobMode,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        super::validate_names(partition, Some(name))?;

        // An earlier open's pending mutations take effect before the blob opens again.
        let generation = self
            .generations
            .lock()
            .get(&(partition.to_string(), name.to_vec()))
            .and_then(Weak::upgrade);
        if let Some(generation) = generation {
            let retired = settle(&mut self.accepted.lock(), &self.ctx, Some(&generation));
            drop(retired);
        }
        self.open_versioned_unsettled(partition, name, versions, mode)
            .await
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        let mut retired = Retired::default();
        let result = self.remove_retired(partition, name, &mut retired).await;
        drop(retired);
        result
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        super::validate_names(partition, None)?;
        self.ctx
            .apply(&self.accepted, Some(Op::Scan), async {
                self.inner.scan(partition).await
            })
            .await
    }
}

/// A blob wrapper that injects deterministic faults based on configuration.
pub struct Blob<B: crate::Blob> {
    inner: Arc<B>,
    ctx: Injector,
    pending: PendingMutations<B>,
    generation: Arc<FileGeneration>,
    /// Tracked size for partial resize support.
    size: Arc<AtomicU64>,
    /// Mutations accepted but not yet applied, shared with the blob's storage.
    accepted: AcceptedMutations,
}

impl<B: crate::Blob> Blob<B> {
    /// A blob outside any storage, with its own list of accepted mutations.
    #[cfg(test)]
    fn new(
        ctx: Injector,
        pending: PendingMutations<B>,
        generation: Arc<FileGeneration>,
        inner: B,
        size: u64,
    ) -> Self {
        Self {
            inner: Arc::new(inner),
            ctx,
            pending,
            generation,
            size: Arc::new(AtomicU64::new(size)),
            accepted: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Another handle on this blob's state, for a mutation that can outlive its call. It leaves
    /// out the shared list of accepted mutations, which would otherwise keep the mutation that
    /// holds this handle alive through the list.
    fn handle(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            ctx: self.ctx.clone(),
            pending: self.pending.clone(),
            generation: self.generation.clone(),
            size: self.size.clone(),
            accepted: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// A host's mutation queue already serializes its in-memory writes.
    /// Other backends need a per-file guard that can span asynchronous I/O.
    async fn lock_mutation(&self) -> Option<AsyncMutexGuard<'_, ()>> {
        if self.ctx.revoked.is_some() {
            return None;
        }
        Some(self.generation.mutation.lock().await)
    }

    /// Return whether mutations on this blob should defer through `self.accepted`.
    ///
    /// A driver polls a deferred mutation once, so a blob that can suspend applies mutations in
    /// call order.
    fn should_defer(&self) -> bool
    where
        B: Faultable,
    {
        B::COMPLETES_IN_ONE_POLL && self.ctx.policy(Config::deferral).is_some()
    }

    /// Accept `mutation` to take effect later when mutations are reordered
    /// (see [`Config::reorder_rate`]).
    async fn defer(&self, mutation: MutationWork, retired: Vec<IoBufs>) -> Result<(), Error> {
        let result = Arc::new(OnceLock::new());
        let mut submission = Some(Accepted {
            generation: self.generation.clone(),
            work: mutation,
            result: result.clone(),
            retired,
        });
        poll_fn(|cx| {
            // A crash must see the operation either before selection or after
            // application. A driver must never sample from a detached queue.
            let _retired = {
                let mut queue = self.accepted.lock();
                if self
                    .ctx
                    .revoked
                    .as_ref()
                    .is_some_and(|revoked| revoked.is_set())
                {
                    return Poll::Ready(result.get().cloned().unwrap_or(Err(Error::Closed)));
                }
                if let Some(entry) = submission.take() {
                    queue.push(entry);
                }
                settle(&mut queue, &self.ctx, None)
            };

            // Release storage locks before invoking the caller's waker.
            if let Some(result) = result.get() {
                return Poll::Ready(result.clone());
            }

            // Only polls and later storage calls drive the mutation, so ask to be polled again.
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }

    /// Validate a nonempty read range without sampling faults. Returns `false` for an empty read,
    /// which must neither drive pending mutations nor draw from the RNG.
    fn preflight_read(&self, offset: u64, len: usize) -> Result<bool, Error>
    where
        B: Faultable,
    {
        if len == 0 {
            return Ok(false);
        }
        self.inner.check_read(offset, len)?;
        Ok(true)
    }

    /// Track the size after a write up to `end` and pass its result on. A write that reports
    /// the blob missing still left its bytes visible, so it counts as a successful one does.
    fn landed(&self, end: u64, result: Result<(), Error>) -> Result<(), Error> {
        if matches!(result, Ok(()) | Err(Error::BlobMissing(_, _))) {
            self.size.fetch_max(end, Ordering::Relaxed);
        }
        result
    }

    fn record_pending(
        &self,
        offset: u64,
        bufs: IoBufs,
        retention: (PartialWriteMode, Probability),
    ) {
        if bufs.is_empty() {
            return;
        }
        let retention = Arc::new(PendingWriteRetention::new(retention, bufs.remaining()));
        self.pending.lock().push(PendingMutation::Write {
            generation: self.generation.clone(),
            blob: self.inner.clone(),
            offset,
            bufs,
            retention,
            selection_offset: 0,
        });
    }

    fn record_pending_resize(&self, len: u64) {
        self.pending.lock().push(PendingMutation::Resize {
            generation: self.generation.clone(),
            blob: self.inner.clone(),
            len,
        });
    }

    /// Retire covered write debt and replay the durable range after any earlier resize debt.
    ///
    /// Returns detached buffers so the caller drops them after releasing the mutation guard.
    #[must_use]
    fn record_durable_range(&self, offset: u64, durable: IoBufs) -> Vec<IoBufs> {
        let len = durable.remaining() as u64;
        if len == 0 {
            return Vec::new();
        }
        let end = offset
            .checked_add(len)
            .expect("submitted write range was validated before mutation");
        let mut pending = self.pending.lock();
        let mutations = std::mem::take(&mut *pending);
        let mut retained = Vec::with_capacity(mutations.len() + 1);
        let mut retired = Vec::new();
        let mut follows_resize = false;
        for mutation in mutations {
            if !Arc::ptr_eq(mutation.generation(), &self.generation) {
                retained.push(mutation);
                continue;
            }
            let (write_generation, write_blob, write_offset, mut bufs, retention, selection) =
                match mutation {
                    PendingMutation::Write {
                        generation,
                        blob,
                        offset,
                        bufs,
                        retention,
                        selection_offset,
                    } => (generation, blob, offset, bufs, retention, selection_offset),
                    resize @ PendingMutation::Resize { .. } => {
                        follows_resize = true;
                        retained.push(resize);
                        continue;
                    }
                    sync @ PendingMutation::Sync { .. } => {
                        retained.push(sync);
                        continue;
                    }
                };
            let write_len = bufs.remaining() as u64;
            let write_end = write_offset
                .checked_add(write_len)
                .expect("pending write ranges are validated before recording");
            let overlap_start = write_offset.max(offset);
            let overlap_end = write_end.min(end);
            if overlap_start >= overlap_end {
                retained.push(PendingMutation::Write {
                    generation: write_generation,
                    blob: write_blob,
                    offset: write_offset,
                    bufs,
                    retention,
                    selection_offset: selection,
                });
                continue;
            }

            let prefix_len = usize::try_from(overlap_start - write_offset)
                .expect("a pending-write subrange fits its source buffer");
            let prefix = bufs.split_to(prefix_len);
            let overlap_len = usize::try_from(overlap_end - overlap_start)
                .expect("an overlapping subrange fits its source buffer");
            retired.push(bufs.split_to(overlap_len));
            if prefix_len != 0 {
                retained.push(PendingMutation::Write {
                    generation: write_generation.clone(),
                    blob: write_blob.clone(),
                    offset: write_offset,
                    bufs: prefix,
                    retention: retention.clone(),
                    selection_offset: selection,
                });
            }
            if overlap_end < write_end {
                let suffix_start = usize::try_from(overlap_end - write_offset)
                    .expect("a pending-write subrange fits its source buffer");
                retained.push(PendingMutation::Write {
                    generation: write_generation,
                    blob: write_blob,
                    offset: overlap_end,
                    bufs,
                    retention,
                    selection_offset: selection
                        .checked_add(suffix_start)
                        .expect("a pending-write fragment stays within its selection"),
                });
            }
        }
        if follows_resize {
            let retention = Arc::new(PendingWriteRetention::new(
                (PartialWriteMode::Prefix, probability!(1.0)),
                durable.remaining(),
            ));
            retained.push(PendingMutation::Write {
                generation: self.generation.clone(),
                blob: self.inner.clone(),
                offset,
                bufs: durable,
                retention,
                selection_offset: 0,
            });
        } else {
            retired.push(durable);
        }
        *pending = retained;
        drop(pending);
        retired
    }

    /// Apply a write under the storage guard. Move detached buffers to the caller
    /// so their destructors run outside the guard.
    async fn write_now(
        &self,
        offset: u64,
        bufs: IoBufs,
        options: WriteOptions,
        write_policy: Option<WriteConfig>,
        sync_rate: Option<Probability>,
        retired: &mut Vec<IoBufs>,
    ) -> Result<(), Error> {
        let total_bytes = bufs.remaining() as u64;
        let sync = options.contains(WriteOptions::SYNC);
        let (should_fail, write_retention) = self.ctx.check_write_fault(write_policy);

        let _mutation = self.lock_mutation().await;
        if should_fail {
            let mut failure = Err(injected_io_error().into());
            if let Some(retention) = write_retention {
                let len = bufs.remaining();
                let retained = self.ctx.retained_bytes(len, retention);
                let bufs = bufs.coalesce();
                let mut mutated = false;
                let mut position = 0;
                while position < len {
                    if !retained[position] {
                        position += 1;
                        continue;
                    }

                    let start = position;
                    while position < len && retained[position] {
                        position += 1;
                    }
                    let end = position;
                    let run_offset = offset
                        .checked_add(start as u64)
                        .ok_or(Error::OffsetOverflow)?;
                    let run = bufs.slice(start..end);
                    let durable = run.clone().into();
                    let result = self
                        .inner
                        .write_at(run_offset, run, options | WriteOptions::SYNC)
                        .await;
                    let run_end = run_offset.saturating_add((end - start) as u64);
                    match self.landed(run_end, result) {
                        Ok(()) => {
                            mutated = true;
                            retired.extend(self.record_durable_range(run_offset, durable));
                        }
                        // The blob was removed: the kept bytes are visible and nothing makes
                        // them durable. The injected failure still stands.
                        Err(Error::BlobMissing(_, _)) => {
                            mutated = true;
                        }
                        // Never report OffsetOverflow after an earlier retained run mutated the
                        // blob: keep the injected failure instead.
                        Err(Error::OffsetOverflow) if mutated => {
                            break;
                        }
                        Err(err) => {
                            failure = Err(err);
                            break;
                        }
                    }
                }
                retired.push(bufs.into());
            }
            return failure;
        }

        if sync && sync_rate.is_some_and(|rate| self.ctx.roll(rate)) {
            let pending = write_retention.map(|retention| (bufs.clone(), retention));
            let result = self
                .inner
                .write_at(offset, bufs, options.without(WriteOptions::SYNC))
                .await;
            self.landed(offset.saturating_add(total_bytes), result)?;
            if let Some((bufs, retention)) = pending {
                self.record_pending(offset, bufs, retention);
            }
            return Err(injected_io_error().into());
        }

        let pending = match (sync, write_retention) {
            (false, Some(retention)) => Some((bufs.clone(), retention)),
            _ => None,
        };
        let durable = sync.then(|| bufs.clone());
        let result = self.inner.write_at(offset, bufs, options).await;
        self.landed(offset.saturating_add(total_bytes), result)?;
        if let Some(durable) = durable {
            retired.extend(self.record_durable_range(offset, durable));
        } else if let Some((bufs, retention)) = pending {
            self.record_pending(offset, bufs, retention);
        }
        Ok(())
    }

    /// Apply a `resize`, injecting its faults and recording its crash evidence.
    async fn resize_now(&self, len: u64, policy: Option<ResizeConfig>) -> Result<(), Error> {
        let (should_fail, partial_rate, retain) = self.ctx.check_resize_fault(policy);
        let _mutation = self.lock_mutation().await;
        if should_fail {
            let current = self.size.load(Ordering::Relaxed);
            if let Some(len) = self.ctx.try_partial(partial_rate, current, len) {
                self.inner.resize(len).await?;
                self.record_pending_resize(len);
                self.size.store(len, Ordering::Relaxed);
                return Err(injected_io_error().into());
            }
            return Err(injected_io_error().into());
        }
        self.inner.resize(len).await?;
        if retain {
            self.record_pending_resize(len);
        }
        self.size.store(len, Ordering::Relaxed);
        Ok(())
    }
}

impl<B: Faultable> crate::Blob for Blob<B> {
    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        let read = async { self.inner.read_at(offset, len, options).await };
        if !self.preflight_read(offset, len)? {
            return read.await;
        }
        self.ctx.apply(&self.accepted, Some(Op::Read), read).await
    }

    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        let bufs = bufs.into();
        assert!(
            len <= bufs.capacity(),
            "read length exceeds buffer capacity"
        );
        let read = async { self.inner.read_at_buf(offset, len, bufs, options).await };
        if !self.preflight_read(offset, len)? {
            return read.await;
        }
        self.ctx.apply(&self.accepted, Some(Op::Read), read).await
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        // Empty and invalid writes are settled at the call, so only real mutations are accepted.
        let bufs = bufs.into();
        let total_bytes = bufs.remaining() as u64;
        if total_bytes == 0 {
            return self.inner.write_at(offset, bufs, options).await;
        }
        self.inner.check_write(offset, total_bytes)?;
        // The queue or the caller must keep the original owners alive outside the
        // guarded future, even if a fault draw panics while the future is polled.
        let (write_policy, sync_rate) = self.ctx.write_policy();
        let mut owners = vec![bufs.clone()];
        if !self.should_defer() {
            let write = self.write_now(offset, bufs, options, write_policy, sync_rate, &mut owners);
            return self.ctx.apply(&self.accepted, None, write).await;
        }

        // The queued mutation can outlive its caller.
        let blob = self.handle();
        let write = async move {
            let mut retired = Vec::new();
            let result = blob
                .write_now(offset, bufs, options, write_policy, sync_rate, &mut retired)
                .await;
            (result, retired)
        };
        self.defer(write.boxed(), owners).await
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        // An invalid length is settled at the call, so only real mutations are accepted.
        self.inner.check_resize(len)?;
        let policy = self.ctx.resize_policy();
        if !self.should_defer() {
            return self
                .ctx
                .apply(&self.accepted, None, self.resize_now(len, policy))
                .await;
        }
        let blob = self.handle();
        let resize = async move { (blob.resize_now(len, policy).await, Vec::new()) };
        self.defer(resize.boxed(), Vec::new()).await
    }

    async fn sync(&self) -> Result<(), Error> {
        self.ctx
            .apply(&self.accepted, Some(Op::Sync), async {
                let _mutation = self.lock_mutation().await;
                self.inner.sync().await?;
                Ok(clear_pending(
                    &self.pending,
                    std::slice::from_ref(&self.generation),
                ))
            })
            .await
            .map(drop)
    }

    async fn start_sync(&self) -> Handle<()> {
        // Retire the evidence of a sync that completes in one poll in the same
        // transaction so a crash cannot race observation of the handle.
        if B::COMPLETES_IN_ONE_POLL {
            return Handle::ready(self.sync().await);
        }

        // Record the cut in mutation order, so writes issued after it stay pending even if they
        // arrive before this sync's result is observed.
        let sync = self
            .ctx
            .apply(&self.accepted, Some(Op::Sync), async {
                let _mutation = self.lock_mutation().await;
                let sync = Arc::new(PendingSync {
                    generation: self.generation.clone(),
                    completion: self.inner.start_sync().await.share_sync(),
                });
                self.pending
                    .lock()
                    .push(PendingMutation::Sync { sync: sync.clone() });
                Ok(sync)
            })
            .await;
        let sync = match sync {
            Ok(sync) => sync,
            Err(err) => return Handle::ready(Err(err)),
        };

        // Polling and dropping the backing completion may reenter the storage.
        let pending = self.pending.clone();
        let mut completion = sync.completion.clone().map(move |result| {
            resolve_pending_sync(&pending, &sync, result.is_ok());
            result
        });

        // Retire a sync that already completed, even if the caller drops its handle.
        (&mut completion)
            .now_or_never()
            .map_or_else(|| Handle::from_future(completion), Handle::ready)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Blob as _, IoBufMut, Runner, Spawner, Storage as _, deterministic,
        mocks::{DelayedSyncBlob, RecordingBlob, RecordingContext},
        storage::{Header, memory::Storage as MemStorage, tests::run_storage_tests},
    };
    use commonware_utils::ScriptedRng;
    use futures::{executor::block_on, task::noop_waker};
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::{
        collections::HashSet,
        future::Future,
        pin::Pin,
        sync::atomic::AtomicBool,
        task::{Context, Poll},
    };

    #[cfg(feature = "arbitrary")]
    #[test]
    fn test_write_config_arbitrary_is_compact_and_covers_grid() {
        use arbitrary::{Arbitrary as _, Unstructured};

        assert_eq!(WriteConfig::size_hint(0), (2, Some(2)));
        let mut input = Unstructured::new(&[0, 0, 0]);
        WriteConfig::arbitrary(&mut input).unwrap();
        assert_eq!(input.len(), 1);

        for cell in 0..WRITE_CONFIG_CELLS {
            let config = write_config_from_cell(cell);
            let rates = cell % WRITE_CONFIG_RATE_PAIRS;
            assert_eq!(
                config.failure_rate,
                Probability::new(u64::from(rates % WRITE_CONFIG_RATE_STEPS), 100).unwrap()
            );
            assert_eq!(
                config.retention_rate,
                Probability::new(u64::from(rates / WRITE_CONFIG_RATE_STEPS), 100).unwrap()
            );
            assert_eq!(
                config.mode,
                if cell < WRITE_CONFIG_RATE_PAIRS {
                    PartialWriteMode::Prefix
                } else {
                    PartialWriteMode::Subset
                }
            );
        }
    }

    struct OperationGate<B, C> {
        inner: Arc<B>,
        context: Arc<C>,
        pause_after_write: bool,
        armed: Arc<AtomicBool>,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        completed: Arc<tokio::sync::Notify>,
    }

    impl<B, C> Clone for OperationGate<B, C> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
                context: self.context.clone(),
                pause_after_write: self.pause_after_write,
                armed: self.armed.clone(),
                started: self.started.clone(),
                release: self.release.clone(),
                completed: self.completed.clone(),
            }
        }
    }

    impl<B, C> OperationGate<B, C> {
        async fn pause(&self, after_write: bool) {
            if self.pause_after_write == after_write && self.armed.swap(false, Ordering::Relaxed) {
                self.started.notify_one();
                self.release.notified().await;
            }
        }
    }

    impl<B: crate::Blob, C: Spawner> crate::Blob for OperationGate<B, C> {
        async fn read_at_buf(
            &self,
            offset: u64,
            len: usize,
            bufs: impl Into<IoBufsMut> + Send,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.inner.read_at_buf(offset, len, bufs, options).await
        }

        async fn read_at(
            &self,
            offset: u64,
            len: usize,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.inner.read_at(offset, len, options).await
        }

        async fn write_at(
            &self,
            offset: u64,
            bufs: impl Into<IoBufs> + Send,
            options: WriteOptions,
        ) -> Result<(), Error> {
            self.inner.write_at(offset, bufs, options).await?;
            self.pause(true).await;
            Ok(())
        }

        async fn resize(&self, len: u64) -> Result<(), Error> {
            self.inner.resize(len).await
        }

        async fn sync(&self) -> Result<(), Error> {
            self.inner.sync().await?;
            self.pause(false).await;
            Ok(())
        }

        async fn start_sync(&self) -> Handle<()> {
            let gate = self.clone();
            let (sender, receiver) = tokio::sync::oneshot::channel();
            drop(self.context.child("sync").spawn(move |_| async move {
                let _ = sender.send(gate.sync().await);
                gate.completed.notify_one();
            }));
            Handle::from_receiver(receiver)
        }
    }

    /// The gate suspends writes and syncs until released.
    impl<B: Faultable, C: Spawner> Faultable for OperationGate<B, C> {
        const COMPLETES_IN_ONE_POLL: bool = false;

        fn check_read(&self, offset: u64, len: usize) -> Result<(), Error> {
            self.inner.check_read(offset, len)
        }

        fn check_write(&self, offset: u64, len: u64) -> Result<(), Error> {
            self.inner.check_write(offset, len)
        }

        fn check_resize(&self, len: u64) -> Result<(), Error> {
            self.inner.check_resize(len)
        }
    }

    /// A started sync stays pending until the test releases it.
    impl Faultable for DelayedSyncBlob<Blob<memory::Blob>> {
        const COMPLETES_IN_ONE_POLL: bool = false;

        fn check_read(&self, offset: u64, len: usize) -> Result<(), Error> {
            self.inner.inner.check_read(offset, len)
        }

        fn check_write(&self, offset: u64, len: u64) -> Result<(), Error> {
            self.inner.inner.check_write(offset, len)
        }

        fn check_resize(&self, len: u64) -> Result<(), Error> {
            self.inner.inner.check_resize(len)
        }
    }

    /// Stands in for a backend that can suspend, so its operations are recorded in call order.
    impl<B: Faultable> Faultable for RecordingBlob<B> {
        const COMPLETES_IN_ONE_POLL: bool = false;

        fn check_read(&self, offset: u64, len: usize) -> Result<(), Error> {
            self.inner.check_read(offset, len)
        }

        fn check_write(&self, offset: u64, len: u64) -> Result<(), Error> {
            self.inner.check_write(offset, len)
        }

        fn check_resize(&self, len: u64) -> Result<(), Error> {
            self.inner.check_resize(len)
        }
    }

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        let waker = noop_waker();
        future.poll(&mut Context::from_waker(&waker))
    }

    /// Test harness with faulty storage wrapping memory storage.
    struct Harness {
        inner: MemStorage,
        storage: Storage<MemStorage>,
        config: Arc<RwLock<Config>>,
    }

    impl Harness {
        fn new(config: Config) -> Self {
            Self::with_seed(42, config)
        }

        fn with_seed(seed: u64, config: Config) -> Self {
            Self::with_rng(Box::new(StdRng::seed_from_u64(seed)), config)
        }

        fn with_rng(rng: BoxDynRng, config: Config) -> Self {
            let inner = MemStorage::new();
            let rng = Arc::new(Mutex::new(rng));
            let config = Arc::new(RwLock::new(config));
            let storage = Storage::new(inner.clone(), rng, config.clone());
            Self {
                inner,
                storage,
                config,
            }
        }
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_start_sync_returns_before_backing_completion<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            let h = Harness::new(Config::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }));
            let (inner, _) = h.inner.open("partition", b"start-sync").await.unwrap();
            inner
                .write_at(0, b"data", WriteOptions::SYNC)
                .await
                .unwrap();

            let started = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let gated = OperationGate {
                inner: Arc::new(inner),
                context: Arc::new(context),
                pause_after_write: false,
                armed: Arc::new(AtomicBool::new(true)),
                started: started.clone(),
                release: release.clone(),
                completed: Arc::new(tokio::sync::Notify::new()),
            };
            let pending = Arc::new(Mutex::new(Vec::new()));
            let blob = Blob::new(
                h.storage.ctx.clone(),
                pending,
                Arc::new(FileGeneration::new()),
                gated,
                4,
            );

            let mut start = Box::pin(blob.start_sync());
            let Poll::Ready(mut completion) = poll_once(start.as_mut()) else {
                panic!("start_sync waited for backing durability");
            };
            started.notified().await;
            assert!(poll_once(Pin::new(&mut completion)).is_pending());
            release.notify_one();
            completion.await.unwrap();
        });
    }

    async fn run_overlapping_barrier(context: impl Spawner, start: bool) {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (inner, _) = h.inner.open("partition", b"overlap").await.unwrap();
        inner
            .write_at(0, b"base", WriteOptions::SYNC)
            .await
            .unwrap();

        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let completed = Arc::new(tokio::sync::Notify::new());
        let gated = OperationGate {
            inner: Arc::new(inner),
            context: Arc::new(context.child("gate")),
            pause_after_write: false,
            armed: Arc::new(AtomicBool::new(true)),
            started: started.clone(),
            release: release.clone(),
            completed: completed.clone(),
        };
        let pending = Arc::new(Mutex::new(Vec::new()));
        let blob = Blob::new(
            h.storage.ctx.clone(),
            pending.clone(),
            Arc::new(FileGeneration::new()),
            gated,
            4,
        );
        let blob = Arc::new(blob);

        let barrier_blob = blob.clone();
        let barrier = context.child("barrier").spawn(move |_| async move {
            if start {
                drop(barrier_blob.start_sync().await);
            } else {
                barrier_blob.sync().await.unwrap();
            }
        });
        started.notified().await;

        let mut late = Box::pin(blob.write_at(0, b"late", WriteOptions::default()));
        if start {
            let Poll::Ready(result) = poll_once(late.as_mut()) else {
                panic!("a started sync blocked a later write");
            };
            result.unwrap();
            release.notify_one();
            barrier.await.unwrap();
            // Wait for backing durability after dropping its completion handle.
            completed.notified().await;
        } else {
            assert!(poll_once(late.as_mut()).is_pending());
            release.notify_one();
            barrier.await.unwrap();
            late.await.unwrap();
        }

        for mutation in std::mem::take(&mut *pending.lock()) {
            match mutation {
                PendingMutation::Write {
                    blob,
                    offset,
                    bufs,
                    retention,
                    ..
                } => {
                    assert_eq!(
                        retention.policy,
                        (PartialWriteMode::Prefix, probability!(1.0))
                    );
                    blob.inner
                        .retain_crash_write(offset, &bufs, || true)
                        .unwrap();
                }
                PendingMutation::Sync { .. } => {}
                PendingMutation::Resize { .. } => panic!("write test recorded a resize"),
            }
        }
        let (durable, len) = h.inner.open("partition", b"overlap").await.unwrap();
        assert_eq!(len, 4);
        assert_eq!(
            durable
                .read_at(0, 4, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"late"
        );
    }

    #[test]
    fn test_completed_backing_write_cannot_record_after_later_full_sync() {
        crate::tokio::Runner::default().start(|context| async move {
            let h = Harness::new(Config::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }));
            let (inner, _) = h.inner.open("partition", b"late-record").await.unwrap();
            inner
                .write_at(0, b"base!", WriteOptions::SYNC)
                .await
                .unwrap();

            let started = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let gated = OperationGate {
                inner: Arc::new(inner),
                context: Arc::new(context),
                pause_after_write: true,
                armed: Arc::new(AtomicBool::new(true)),
                started: started.clone(),
                release: release.clone(),
                completed: Arc::new(tokio::sync::Notify::new()),
            };
            let pending = Arc::new(Mutex::new(Vec::new()));
            let blob = Blob::new(
                h.storage.ctx.clone(),
                pending.clone(),
                Arc::new(FileGeneration::new()),
                gated,
                5,
            );
            let blob = Arc::new(blob);

            let mut stale = Box::pin(blob.write_at(0, b"stale", WriteOptions::default()));
            assert!(poll_once(stale.as_mut()).is_pending());
            started.notified().await;

            *h.config.write() = Config::default();
            let fresh_blob = blob.clone();
            let mut fresh = Box::pin(async move {
                fresh_blob
                    .write_at(0, b"fresh", WriteOptions::default())
                    .await?;
                fresh_blob.sync().await
            });
            assert!(poll_once(fresh.as_mut()).is_pending());

            release.notify_one();
            stale.await.unwrap();
            fresh.await.unwrap();

            for mutation in std::mem::take(&mut *pending.lock()) {
                let PendingMutation::Write {
                    blob,
                    offset,
                    bufs,
                    retention,
                    ..
                } = mutation
                else {
                    panic!("write test recorded a resize");
                };
                assert_eq!(
                    retention.policy,
                    (PartialWriteMode::Prefix, probability!(1.0))
                );
                blob.inner
                    .retain_crash_write(offset, &bufs, || true)
                    .unwrap();
            }
            let (durable, len) = h.inner.open("partition", b"late-record").await.unwrap();
            assert_eq!(len, 5);
            assert_eq!(
                durable
                    .read_at(0, 5, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"fresh"
            );
        });
    }

    async fn run_subset_overwrite(seed: u64, original: &[u8], replacement: &[u8]) -> Vec<u8> {
        assert_eq!(original.len(), replacement.len());

        let h = Harness::with_seed(
            seed,
            Config::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.5),
                mode: PartialWriteMode::Subset,
            }),
        );
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, original.to_vec(), WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();

        {
            let mut config = h.config.write();
            config.write_rate = Some(WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.5),
                mode: PartialWriteMode::Subset,
            });
        }

        let result = blob
            .write_at(0, replacement.to_vec(), WriteOptions::default())
            .await;
        assert!(matches!(result, Err(Error::Io(_))));

        let (inner_blob, size) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(size, original.len() as u64);
        inner_blob
            .read_at(0, original.len(), ReadOptions::default())
            .await
            .unwrap()
            .coalesce()
            .as_ref()
            .to_vec()
    }

    async fn run_random_crash(seed: u64, len: usize) -> Vec<u8> {
        let h = Harness::with_seed(
            seed,
            Config::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.5),
                mode: PartialWriteMode::Subset,
            }),
        );
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, vec![0; len], WriteOptions::SYNC)
            .await
            .unwrap();
        blob.write_at(0, vec![1; len], WriteOptions::default())
            .await
            .unwrap();

        // The retention policy is part of the completed write, not a global crash-time choice.
        h.config.write().write_rate = None;
        h.storage.crash().unwrap();

        let (blob, durable_len) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(durable_len, len as u64);
        blob.read_at(0, len, ReadOptions::default())
            .await
            .unwrap()
            .coalesce()
            .as_ref()
            .to_vec()
    }

    #[tokio::test]
    async fn test_reopened_sync_clears_prior_handle_crash_writes() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"stale", WriteOptions::default())
            .await
            .unwrap();
        drop(blob);

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"fresh", WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        drop(blob);

        h.storage.crash().unwrap();
        let (blob, len) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(len, 5);
        assert_eq!(
            blob.read_at(0, 5, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"fresh"
        );
    }

    #[tokio::test]
    async fn test_dropped_completed_start_sync_clears_the_crash_epoch() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"stale", WriteOptions::default())
            .await
            .unwrap();
        h.config.write().write_rate = None;
        blob.write_at(0, b"fresh", WriteOptions::default())
            .await
            .unwrap();

        let completion = blob.start_sync().await;
        drop(completion);

        h.config.write().write_rate = Some(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        });
        blob.write_at(5, b"later", WriteOptions::default())
            .await
            .unwrap();
        h.storage.crash().unwrap();

        let (blob, len) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(len, 10);
        assert_eq!(
            blob.read_at(0, 10, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"freshlater"
        );
    }

    #[rstest]
    #[case::direct(false)]
    #[case::deferred(true)]
    fn test_write_unwind_releases_buffer_outside_queue(#[case] deferred: bool) {
        struct Owner(Weak<Mutex<Vec<Accepted>>>, std::sync::mpsc::Sender<bool>);

        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        impl Drop for Owner {
            fn drop(&mut self) {
                // Reentering storage would hang if this thread still held the queue.
                let unlocked = self.0.upgrade().unwrap().try_lock().is_some();
                self.1.send(unlocked).unwrap();
            }
        }

        // Exhaust the scripted RNG on the write fault draw, after any deferral draw.
        let mut config = Config::in_call_order().write(WriteConfig {
            failure_rate: probability!(0.5),
            retention_rate: probability!(0.0),
            mode: PartialWriteMode::Prefix,
        });
        if deferred {
            config = config.reorder(probability!(0.5));
        }
        let rng = ScriptedRng::new(deferred.then_some(u64::MAX));
        let h = Harness::with_rng(Box::new(rng), config);
        let storage = h.storage.with_revocation(Arc::new(Revocation::default()));
        let (blob, _) = block_on(storage.open("part", b"blob")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let bytes = bytes::Bytes::from_owner(Owner(Arc::downgrade(&storage.accepted), tx));

        // A deferred write can retain its owner until the queue is discarded.
        let write = blob.write_at(0, bytes, WriteOptions::default());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| block_on(write)));
        let panic = result.unwrap_err();
        assert!(crate::utils::extract_panic_message(&*panic).contains("scripted RNG"));
        drop(storage.crash().unwrap());
        assert_eq!(rx.try_recv(), Ok(true));
    }

    #[test]
    fn test_settle_does_not_retry_finished_or_panicked_writes() {
        // Defer the first write, then defer both. Only the second can fault.
        let h = Harness::with_rng(Box::new(ScriptedRng::new([0, 0, 0])), Config::default());
        let storage = h.storage.with_revocation(Arc::new(Revocation::default()));
        let (a, _) = block_on(storage.open("a", b"one")).unwrap();
        let (b, _) = block_on(storage.open("b", b"two")).unwrap();
        let mut first = Box::pin(a.write_at(0, b"x", WriteOptions::SYNC));
        assert!(first.as_mut().now_or_never().is_none());
        h.config.write().write_rate = Some(WriteConfig {
            failure_rate: probability!(0.5),
            retention_rate: probability!(0.0),
            mode: PartialWriteMode::Prefix,
        });
        let mut second = Box::pin(b.write_at(0, b"y", WriteOptions::default()));
        assert!(second.as_mut().now_or_never().is_none());

        // An independent driver applies the first write, then exhausts the script.
        *h.config.write() = Config::in_call_order();
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| block_on(storage.scan("a"))));
        assert!(
            crate::utils::extract_panic_message(&*outcome.unwrap_err()).contains("scripted RNG")
        );

        // The successful caller keeps its acknowledgement. No driver can poll either write again.
        first.now_or_never().unwrap().unwrap();
        assert!(matches!(second.now_or_never(), Some(Err(Error::Closed))));
        assert_eq!(block_on(storage.scan("a")).unwrap(), vec![b"one".to_vec()]);
    }

    #[test]
    fn test_crash_releases_replayed_byte_selections() {
        let config = Config::in_call_order().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        });
        let h = Harness::new(config);
        let (blob, _) = block_on(h.storage.open("part", b"blob")).unwrap();

        // Reusing one buffer must not keep one byte-selection map per overwrite.
        let bytes = crate::IoBuf::from(vec![17u8; 1024]);
        for _ in 0..8 {
            block_on(blob.write_at(0, bytes.clone(), WriteOptions::default())).unwrap();
        }
        let first = {
            let pending = h.storage.pending.lock();
            let PendingMutation::Write { retention, .. } = &pending[0] else {
                panic!("expected a pending write");
            };
            Arc::downgrade(retention)
        };

        // Teardown still holds caller-owned buffers after the final fragment is replayed.
        let retired = h.storage.crash().unwrap();
        assert!(first.upgrade().is_none());
        drop(retired);
    }

    #[tokio::test]
    async fn test_full_sync_releases_mutation_guard_before_retiring_buffers() {
        struct Owner(Arc<FileGeneration>, Arc<AtomicBool>);

        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        impl Drop for Owner {
            fn drop(&mut self) {
                self.1
                    .store(self.0.mutation.try_lock().is_ok(), Ordering::Relaxed);
            }
        }

        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        for start in [true, false] {
            let unlocked = Arc::new(AtomicBool::new(false));
            let buf = bytes::Bytes::from_owner(Owner(blob.generation.clone(), unlocked.clone()));
            blob.write_at(0, buf, WriteOptions::default())
                .await
                .unwrap();
            if start {
                drop(blob.start_sync().await);
            } else {
                blob.sync().await.unwrap();
            }
            assert!(unlocked.load(Ordering::Relaxed), "start_sync = {start}");
        }

        let unlocked = Arc::new(AtomicBool::new(false));
        let buf = bytes::Bytes::from_owner(Owner(blob.generation.clone(), unlocked.clone()));
        blob.write_at(0, buf, WriteOptions::SYNC).await.unwrap();
        assert!(unlocked.load(Ordering::Relaxed), "WriteOptions::SYNC");

        // Multi-chunk injected partial writes must also drop original chunk owners unlocked.
        {
            let mut cfg = h.config.write();
            cfg.write_rate = Some(WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            });
        }
        let unlocked_a = Arc::new(AtomicBool::new(false));
        let unlocked_b = Arc::new(AtomicBool::new(false));
        let chunks = IoBufs::from(vec![
            crate::IoBuf::from(bytes::Bytes::from_owner(Owner(
                blob.generation.clone(),
                unlocked_a.clone(),
            ))),
            crate::IoBuf::from(bytes::Bytes::from_owner(Owner(
                blob.generation.clone(),
                unlocked_b.clone(),
            ))),
        ]);
        let err = blob
            .write_at(0, chunks, WriteOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        assert!(unlocked_a.load(Ordering::Relaxed), "multi-chunk owner a");
        assert!(unlocked_b.load(Ordering::Relaxed), "multi-chunk owner b");

        // Backing SYNC write errors (such as writing after removal) must also drop owners unlocked.
        h.config.write().write_rate = None;
        h.storage.remove("partition", Some(b"test")).await.unwrap();
        let unlocked = Arc::new(AtomicBool::new(false));
        let buf = bytes::Bytes::from_owner(Owner(blob.generation.clone(), unlocked.clone()));
        let err = blob.write_at(0, buf, WriteOptions::SYNC).await.unwrap_err();
        assert!(matches!(err, Error::BlobMissing(_, _)));
        assert!(
            unlocked.load(Ordering::Relaxed),
            "WriteOptions::SYNC on removed blob"
        );
    }

    #[tokio::test]
    async fn test_start_sync_observes_the_backing_completion_without_the_mutation_lock() {
        let h = Harness::new(Config::default());
        let (inner, _) = h.storage.open("partition", b"test").await.unwrap();
        let generation = inner.generation.clone();
        let (delayed, gate) = DelayedSyncBlob::new(inner);
        gate.unblock();
        let pending = Arc::new(Mutex::new(Vec::new()));
        let blob = Blob::new(
            h.storage.ctx.clone(),
            pending.clone(),
            generation,
            delayed,
            0,
        );

        // This backing completion takes the same mutation lock when polled. It can finish
        // during admission only after the wrapper releases that lock.
        drop(blob.start_sync().await);
        assert!(pending.lock().is_empty());
    }

    #[tokio::test]
    async fn test_dropped_ready_start_sync_resolves_at_admission() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        let (other, _) = h.storage.open("partition", b"other").await.unwrap();
        other
            .write_at(0, b"x", WriteOptions::default())
            .await
            .unwrap();

        // A sync that completes during admission releases its cut and the writes it covers
        // without being observed.
        for round in 0..8u8 {
            blob.write_at(0, vec![round; 4], WriteOptions::default())
                .await
                .unwrap();
            drop(blob.start_sync().await);
            assert_eq!(h.storage.pending.lock().len(), 1);
        }

        // A sync that fails during admission leaves earlier writes pending without retaining
        // its cut.
        blob.write_at(0, b"lost", WriteOptions::default())
            .await
            .unwrap();
        h.inner.remove("partition", Some(b"test")).await.unwrap();
        let completion = blob.start_sync().await;
        let unresolved = |pending: &[PendingMutation<_>]| {
            pending
                .iter()
                .map(|mutation| matches!(mutation, PendingMutation::Write { .. }))
                .collect::<Vec<_>>()
        };
        assert_eq!(unresolved(&h.storage.pending.lock()), [true, true]);
        assert!(matches!(completion.await, Err(Error::BlobMissing(..))));
        assert_eq!(unresolved(&h.storage.pending.lock()), [true, true]);
    }

    #[test]
    fn test_dropped_pending_start_sync_keeps_its_crash_cut() {
        crate::tokio::Runner::default().start(|context| async move {
            let h = Harness::new(Config::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }));
            let (inner, _) = h.inner.open("partition", b"pending").await.unwrap();
            let started = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let completed = Arc::new(tokio::sync::Notify::new());
            let gated = OperationGate {
                inner: Arc::new(inner),
                context: Arc::new(context),
                pause_after_write: false,
                armed: Arc::new(AtomicBool::new(true)),
                started: started.clone(),
                release: release.clone(),
                completed: completed.clone(),
            };
            let pending = Arc::new(Mutex::new(Vec::new()));
            let blob = Blob::new(
                h.storage.ctx.clone(),
                pending.clone(),
                Arc::new(FileGeneration::new()),
                gated,
                0,
            );
            blob.write_at(0, b"data", WriteOptions::default())
                .await
                .unwrap();

            // Crash replay still owes the write while the unobserved sync is incomplete.
            drop(blob.start_sync().await);
            started.notified().await;
            let cut = {
                let pending = pending.lock();
                let [
                    PendingMutation::Write { .. },
                    PendingMutation::Sync { sync },
                ] = &pending[..]
                else {
                    panic!("an incomplete sync must retain its cut after the write it covers");
                };
                sync.clone()
            };
            assert!(cut.completion.peek().is_none());

            // Once the backing sync completes, the retained cut covers the write.
            release.notify_one();
            completed.notified().await;
            assert!(matches!(cut.completion.peek(), Some(Ok(()))));
            assert_eq!(pending.lock().len(), 2);
        });
    }

    #[tokio::test]
    async fn test_sync_write_does_not_barrier_disjoint_pending_write() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"........", WriteOptions::SYNC)
            .await
            .unwrap();

        blob.write_at(0, b"A", WriteOptions::default())
            .await
            .unwrap();
        blob.write_at(7, b"Z", WriteOptions::SYNC).await.unwrap();
        h.storage.crash().unwrap();

        let (durable, len) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(len, 8);
        assert_eq!(
            durable
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"A......Z"
        );
    }

    #[tokio::test]
    async fn test_sync_write_retires_only_overlapping_pending_bytes() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        let (other, _) = h.storage.open("partition", b"other").await.unwrap();
        for candidate in [&blob, &other] {
            candidate
                .write_at(0, b"........", WriteOptions::SYNC)
                .await
                .unwrap();
        }

        blob.write_at(0, b"ABCDEFGH", WriteOptions::default())
            .await
            .unwrap();
        other
            .write_at(0, b"12345678", WriteOptions::default())
            .await
            .unwrap();
        blob.write_at(3, b"xy", WriteOptions::SYNC).await.unwrap();
        h.storage.crash().unwrap();

        let (durable, _) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(
            durable
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"ABCxyFGH"
        );
        let (durable, _) = h.inner.open("partition", b"other").await.unwrap();
        assert_eq!(
            durable
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"12345678"
        );
    }

    #[tokio::test]
    async fn test_range_sync_preserves_prefix_retention_across_pending_fragments() {
        let mut exercised = false;
        for seed in 0..64 {
            let h = Harness::with_seed(
                seed,
                Config::default().write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(0.5),
                    mode: PartialWriteMode::Prefix,
                }),
            );
            let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
            blob.write_at(0, b"........", WriteOptions::SYNC)
                .await
                .unwrap();
            blob.write_at(0, b"ABCDEFGH", WriteOptions::default())
                .await
                .unwrap();
            blob.write_at(3, b"xy", WriteOptions::SYNC).await.unwrap();

            h.storage.crash().unwrap();
            let (durable, _) = h.inner.open("partition", b"test").await.unwrap();
            let durable = durable
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            if durable.as_ref()[..3].contains(&b'.') {
                exercised = true;
                assert_eq!(&durable.as_ref()[5..], b"...");
            }
        }
        assert!(exercised, "seed sweep must exercise a partial prefix");
    }

    #[tokio::test]
    async fn test_crash_replays_writes_and_resizes_in_issue_order() {
        let retained_resizes = [u64::MAX, 0].repeat(3);
        // The script covers fault draws only, so mutations apply in call order.
        let h = Harness::with_rng(
            Box::new(ScriptedRng::new(retained_resizes)),
            Config::default()
                .reorder(probability!(0.0))
                .write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                })
                .resize(ResizeConfig {
                    failure_rate: probability!(0.5),
                    partial_rate: probability!(0.0),
                }),
        );
        let (write_then_resize, _) = h.storage.open("partition", b"first").await.unwrap();
        write_then_resize
            .write_at(0, b"abcdef", WriteOptions::default())
            .await
            .unwrap();
        write_then_resize.resize(3).await.unwrap();
        write_then_resize.resize(5).await.unwrap();

        let (resize_then_write, _) = h.storage.open("partition", b"second").await.unwrap();
        resize_then_write
            .write_at(0, b"abcdef", WriteOptions::SYNC)
            .await
            .unwrap();
        resize_then_write.resize(3).await.unwrap();
        resize_then_write
            .write_at(5, b"X", WriteOptions::default())
            .await
            .unwrap();

        h.storage.crash().unwrap();

        let (first, len) = h.inner.open("partition", b"first").await.unwrap();
        assert_eq!(len, 5);
        assert_eq!(
            first
                .read_at(0, 5, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"abc\0\0"
        );
        let (second, len) = h.inner.open("partition", b"second").await.unwrap();
        assert_eq!(len, 6);
        assert_eq!(
            second
                .read_at(0, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"abc\0\0X"
        );
    }

    #[tokio::test]
    async fn test_partial_sync_write_replays_after_retained_resize() {
        let retained_resize = [u64::MAX, 0];
        let retained_write_bytes = [0, u64::MAX, 0, u64::MAX];
        // The script covers fault draws only, so mutations apply in call order.
        let h = Harness::with_rng(
            Box::new(ScriptedRng::new(
                retained_resize.into_iter().chain(retained_write_bytes),
            )),
            Config::default()
                .reorder(probability!(0.0))
                .resize(ResizeConfig {
                    failure_rate: probability!(0.5),
                    partial_rate: probability!(0.0),
                }),
        );
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"abcdefghij", WriteOptions::SYNC)
            .await
            .unwrap();
        blob.resize(3).await.unwrap();
        {
            let mut config = h.config.write();
            config.write_rate = Some(WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.5),
                mode: PartialWriteMode::Subset,
            });
        }

        assert!(blob.write_at(6, b"WXYZ", WriteOptions::SYNC).await.is_err());
        let (before, _) = h.inner.open("partition", b"test").await.unwrap();
        let before = before
            .read_at(0, 10, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        let mut expected = b"abc".to_vec();
        for (index, replacement) in b"WXYZ".iter().copied().enumerate() {
            let index = index + 6;
            if before.as_ref()[index] != replacement {
                continue;
            }
            expected.resize(index + 1, 0);
            expected[index] = replacement;
        }
        assert!(expected.len() > 3);

        h.storage.crash().unwrap();

        let (durable, len) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(len, expected.len() as u64);
        assert_eq!(
            durable
                .read_at(0, expected.len(), ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            expected
        );
    }

    #[tokio::test]
    async fn test_preissued_sync_write_survives_failed_partial_resize() {
        let h = Harness::new(Config::in_call_order().resize(ResizeConfig {
            failure_rate: probability!(1.0),
            partial_rate: probability!(1.0),
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"abcdefghij", WriteOptions::SYNC)
            .await
            .unwrap();

        let (resize, write) = tokio::join!(biased;
            blob.resize(0),
            blob.write_at(10, b"X", WriteOptions::SYNC),
        );
        assert!(resize.is_err());
        write.unwrap();

        let retained_len = h
            .storage
            .pending
            .lock()
            .iter()
            .find_map(|mutation| match mutation {
                PendingMutation::Resize { len, .. } => Some(*len),
                PendingMutation::Write { .. } | PendingMutation::Sync { .. } => None,
            })
            .unwrap();
        h.storage.crash().unwrap();

        let (durable, len) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(len, 11);
        let mut expected = b"abcdefghij".to_vec();
        expected.truncate(retained_len as usize);
        expected.resize(10, 0);
        expected.push(b'X');
        assert_eq!(
            durable
                .read_at(0, 11, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            expected
        );
    }

    #[tokio::test]
    async fn test_partial_sync_write_retires_each_persisted_range() {
        for partial_write_mode in [PartialWriteMode::Prefix, PartialWriteMode::Subset] {
            let h = Harness::new(Config::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }));
            let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
            blob.write_at(0, b"........", WriteOptions::SYNC)
                .await
                .unwrap();
            blob.write_at(0, b"ABCDEFGH", WriteOptions::default())
                .await
                .unwrap();
            {
                let mut config = h.config.write();
                config.write_rate = Some(WriteConfig {
                    failure_rate: probability!(1.0),
                    retention_rate: probability!(0.5),
                    mode: partial_write_mode,
                });
            }

            assert!(blob.write_at(2, b"wxyz", WriteOptions::SYNC).await.is_err());
            let (before, _) = h.inner.open("partition", b"test").await.unwrap();
            let before = before
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            h.storage.crash().unwrap();
            let (after, _) = h.inner.open("partition", b"test").await.unwrap();
            let after = after
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            for (index, (&before, &after)) in before
                .as_ref()
                .iter()
                .zip(after.as_ref().iter())
                .enumerate()
            {
                let expected = if before == b'.' {
                    b'A' + index as u8
                } else {
                    before
                };
                assert_eq!(
                    after, expected,
                    "mode={partial_write_mode:?}, index={index}"
                );
            }
        }
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_full_sync_epoch_is_linearized_with_overlapping_write<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            run_overlapping_barrier(context, false).await;
        });
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_dropped_start_sync_epoch_is_linearized_with_overlapping_write<R: Runner>(
        #[case] runner: R,
    ) where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            run_overlapping_barrier(context, true).await;
        });
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_faulty_storage_no_faults<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            let h = Harness::new(Config::default());
            run_storage_tests(context, h.storage).await;
        });
    }

    #[test]
    fn test_probability_endpoints_do_not_consume_randomness() {
        let expected = Harness::with_seed(0, Config::default());
        let expected = expected.storage.ctx.rng.lock().random::<u64>();

        let h = Harness::with_seed(0, Config::default());
        for (probability, outcome) in [(probability!(0.0), false), (probability!(1.0), true)] {
            assert_eq!(h.storage.ctx.roll(probability), outcome);
            for mode in [PartialWriteMode::Prefix, PartialWriteMode::Subset] {
                assert_eq!(
                    h.storage.ctx.retained_bytes(4, (mode, probability)),
                    [outcome; 4]
                );
            }
        }

        assert_eq!(h.storage.ctx.rng.lock().random::<u64>(), expected);
    }

    #[test]
    fn test_prefix_retention_rate_selects_inclusive_prefix() {
        let h = Harness::new(Config::default());
        let mut observed = [false; 5];
        for seed in 0..512 {
            let h = Harness::with_seed(seed, Config::default());
            let retained = h
                .storage
                .ctx
                .retained_bytes(4, (PartialWriteMode::Prefix, probability!(0.5)));
            let prefix_len = retained.iter().take_while(|&&keep| keep).count();
            assert!(retained[prefix_len..].iter().all(|&keep| !keep));
            observed[prefix_len] = true;
        }
        assert!(observed.iter().all(|&seen| seen));

        assert!(
            h.storage
                .ctx
                .retained_bytes(0, (PartialWriteMode::Prefix, probability!(0.5)))
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_write_rejects_offset_overflow_before_retention() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(1.0),
            retention_rate: probability!(0.5),
            mode: PartialWriteMode::Subset,
        }));
        let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();
        assert!(matches!(
            blob.write_at(u64::MAX, vec![1, 2], WriteOptions::default())
                .await,
            Err(Error::OffsetOverflow)
        ));
        let (_, len) = h.inner.open("partition", b"blob").await.unwrap();
        assert_eq!(len, 0);
    }

    #[tokio::test]
    async fn test_write_past_largest_offset_is_not_faulted() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(1.0),
            retention_rate: probability!(0.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();

        // A write ending past the largest file offset fails as the inner backend rejects it,
        // whether it starts below that offset or past it.
        let last = i64::MAX as u64;
        for offset in [last - 1, last + 1] {
            let result = blob
                .write_at(offset, vec![1, 2], WriteOptions::default())
                .await;
            assert!(
                matches!(result, Err(Error::OffsetOverflow)),
                "offset={offset} result={result:?}"
            );
        }
        let (_, len) = h.inner.open("partition", b"blob").await.unwrap();
        assert_eq!(len, 0);
    }

    #[tokio::test]
    async fn test_failed_write_can_retain_every_byte() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(1.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();

        assert!(matches!(
            blob.write_at(0, b"x", WriteOptions::default()).await,
            Err(Error::Io(_))
        ));
        let (durable, len) = h.inner.open("partition", b"blob").await.unwrap();
        assert_eq!(len, 1);
        assert_eq!(
            durable
                .read_at(0, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"x"
        );
    }

    #[tokio::test]
    async fn test_faulty_blob_forwards_read_options_without_faults() {
        let (inner, recordings) = RecordingContext::new(MemStorage::new());
        let rng = Arc::new(Mutex::new(Box::new(StdRng::seed_from_u64(42)) as BoxDynRng));
        let storage = Storage::new(inner, rng, Arc::new(RwLock::new(Config::default())));
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        blob.write_at(0, b"data", WriteOptions::default())
            .await
            .unwrap();
        recordings.clear();

        // With fault rates disabled, both read entry points must preserve DONT_CACHE.
        let read = blob.read_at(0, 4, ReadOptions::DONT_CACHE).await.unwrap();
        assert_eq!(read.coalesce(), b"data");
        let read = blob
            .read_at_buf(0, 4, IoBufMut::with_capacity(4), ReadOptions::DONT_CACHE)
            .await
            .unwrap();
        assert_eq!(read.coalesce(), b"data");

        assert_eq!(
            recordings.snapshot().reads,
            vec![ReadOptions::DONT_CACHE, ReadOptions::DONT_CACHE]
        );
    }

    #[tokio::test]
    async fn test_faulty_storage_sync_always_fails() {
        let h = Harness::new(Config::default().sync(probability!(1.0)));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"data".to_vec(), WriteOptions::default())
            .await
            .unwrap();

        assert!(matches!(blob.sync().await, Err(Error::Io(_))));
    }

    #[tokio::test]
    async fn test_faulty_storage_start_sync_always_fails() {
        let h = Harness::new(
            Config::default()
                .write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                })
                .sync(probability!(1.0)),
        );

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"data".to_vec(), WriteOptions::default())
            .await
            .unwrap();

        let result = blob.start_sync().await.await;
        assert!(matches!(result, Err(Error::Io(_))));
        assert_eq!(h.storage.pending.lock().len(), 1);
    }

    #[tokio::test]
    async fn test_faulty_storage_write_always_fails() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(1.0),
            retention_rate: probability!(0.0),
            mode: PartialWriteMode::Prefix,
        }));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();

        assert!(matches!(
            blob.write_at(0, b"data".to_vec(), WriteOptions::default())
                .await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn test_faulty_storage_write_at_sync_write_always_fails() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(1.0),
            retention_rate: probability!(0.0),
            mode: PartialWriteMode::Prefix,
        }));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();

        assert!(matches!(
            blob.write_at(0, b"data".to_vec(), WriteOptions::SYNC).await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn test_faulty_storage_write_at_sync_failure_is_not_durable() {
        let h = Harness::new(Config::default().sync(probability!(1.0)));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();

        assert!(matches!(
            blob.write_at(0, b"data".to_vec(), WriteOptions::SYNC).await,
            Err(Error::Io(_))
        ));

        let (_reopened, size) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(size, 0);
    }

    #[tokio::test]
    async fn test_faulty_storage_empty_write_at_sync_does_not_sync_prior_write() {
        let h = Harness::new(Config::default().sync(probability!(1.0)));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"data".to_vec(), WriteOptions::default())
            .await
            .unwrap();

        blob.write_at(4, Vec::<u8>::new(), WriteOptions::SYNC)
            .await
            .unwrap();

        let (_reopened, size) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(size, 0);
    }

    #[tokio::test]
    async fn test_faulty_storage_empty_write_at_keeps_size() {
        let h = Harness::new(Config::default());

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"data".to_vec(), WriteOptions::default())
            .await
            .unwrap();

        // An empty write past the end leaves the size a partial resize starts from.
        blob.write_at(8, Vec::<u8>::new(), WriteOptions::default())
            .await
            .unwrap();
        assert_eq!(blob.size.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn test_faulty_storage_write_after_remove() {
        let h = Harness::new(Config::default());
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        h.storage.remove("partition", Some(b"test")).await.unwrap();

        // A durable write to a removed blob reports it missing and still counts toward the
        // size a partial resize starts from.
        let result = blob.write_at(0, b"data".to_vec(), WriteOptions::SYNC).await;
        assert!(
            matches!(result, Err(Error::BlobMissing(_, _))),
            "{result:?}"
        );
        assert_eq!(blob.size.load(Ordering::Relaxed), 4);

        // A failed write that keeps its bytes reports the injected failure, not a missing blob.
        *h.config.write() = Config::default().write(WriteConfig {
            failure_rate: probability!(1.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        });
        let result = blob
            .write_at(4, b"more".to_vec(), WriteOptions::default())
            .await;
        assert!(matches!(result, Err(Error::Io(_))), "{result:?}");
        assert_eq!(blob.size.load(Ordering::Relaxed), 8);
        let read = blob.read_at(0, 8, ReadOptions::default()).await.unwrap();
        assert_eq!(read.coalesce().as_ref(), b"datamore");
    }

    #[tokio::test]
    async fn test_empty_unsynced_write_does_not_create_crash_debt() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, Vec::<u8>::new(), WriteOptions::default())
            .await
            .unwrap();
        assert!(h.storage.pending.lock().is_empty());
    }

    #[tokio::test]
    async fn test_faulty_storage_read_always_fails() {
        let h = Harness::new(Config::default());

        // Write some data first (no faults)
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"data".to_vec(), WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();

        // Enable read faults
        h.config.write().read_rate = Some(probability!(1.0));

        assert!(
            blob.read_at(5, 0, ReadOptions::default())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            blob.read_at(0, 4, ReadOptions::default()).await,
            Err(Error::Io(_))
        ));
        assert!(matches!(
            blob.read_at(i64::MAX as u64, 4, ReadOptions::default())
                .await,
            Err(Error::OffsetOverflow)
        ));
    }

    /// The largest valid offset leaves room for the blob's own header, whose size depends on the
    /// layout the blob was created with. A range past it fails with [Error::OffsetOverflow] and
    /// never draws a fault, even when every fault rate is one.
    #[allow(deprecated)]
    #[rstest]
    // The header is the bare prelude.
    #[case::v0(crate::BlobLayout::V0)]
    // The header fills one page.
    #[case::v1(crate::BlobLayout::V1)]
    #[tokio::test]
    async fn test_memory_preflight_rejects_header_window_before_faulting(
        #[case] layout: crate::BlobLayout,
    ) {
        let h = Harness::new(
            Config::default()
                .read(probability!(1.0))
                .write(WriteConfig {
                    failure_rate: probability!(1.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                })
                .resize(ResizeConfig {
                    failure_rate: probability!(1.0),
                    partial_rate: probability!(1.0),
                }),
        );

        // Install an empty blob of the chosen layout before opening it.
        let version = crate::DEFAULT_BLOB_VERSION;
        let (region, _) = Header::create(&(layout..=layout), &(version..=version));
        h.inner.set_raw_blob("partition", b"test", region);
        let (blob, len) = h.storage.open("partition", b"test").await.unwrap();
        assert_eq!(len, 0);
        let options = ReadOptions::default();
        let last = i64::MAX as u64 - layout.data_offset();

        // Ranges inside the header window below i64::MAX fail with OffsetOverflow instead of
        // drawing faults or partially mutating the blob.
        assert!(matches!(
            blob.read_at(last, 1, options).await,
            Err(Error::OffsetOverflow)
        ));
        assert!(matches!(
            blob.read_at_buf(last, 1, IoBufMut::with_capacity(1), options)
                .await,
            Err(Error::OffsetOverflow)
        ));
        assert!(matches!(
            blob.read_at(last - 1, 1, options).await,
            Err(Error::Io(_))
        ));
        assert!(matches!(
            blob.write_at(last, b"x", WriteOptions::default()).await,
            Err(Error::OffsetOverflow)
        ));
        assert!(matches!(
            blob.resize(last + 1).await,
            Err(Error::OffsetOverflow)
        ));
        assert!(matches!(
            blob.resize(i64::MAX as u64).await,
            Err(Error::OffsetOverflow)
        ));
        assert_eq!(blob.size.load(Ordering::Relaxed), 0);
        assert!(h.storage.pending.lock().is_empty());
    }

    /// A wrapped blob that is not the memory blob itself still answers for its own header. A range
    /// inside the header window below `i64::MAX` is rejected before a fault is drawn, and the last
    /// range below the window draws one.
    #[tokio::test]
    async fn test_wrapped_preflight_rejects_header_window_before_faulting() {
        // Script one draw, for the only valid range. Any other draw exhausts the script and panics.
        let rate = probability!(0.5);
        let config = Config::default()
            .read(rate)
            .write(WriteConfig {
                failure_rate: rate,
                retention_rate: rate,
                mode: PartialWriteMode::Prefix,
            })
            .resize(ResizeConfig {
                failure_rate: rate,
                partial_rate: rate,
            });
        let (inner, recordings) = RecordingContext::new(MemStorage::new());
        let rng: BoxDynRng = ScriptedRng::new([0]).into();
        let storage = Storage::new(
            inner,
            Arc::new(Mutex::new(rng)),
            Arc::new(RwLock::new(config)),
        );
        let (blob, _) = storage.open("partition", b"test").await.unwrap();
        let options = ReadOptions::default();
        let last = i64::MAX as u64 - crate::DEFAULT_BLOB_LAYOUT.data_offset();

        // Every operation that ends inside the window fails without a draw.
        assert!(matches!(
            blob.read_at(last, 1, options).await,
            Err(Error::OffsetOverflow)
        ));
        assert!(matches!(
            blob.read_at_buf(last, 1, IoBufMut::with_capacity(1), options)
                .await,
            Err(Error::OffsetOverflow)
        ));
        assert!(matches!(
            blob.write_at(last, b"x", WriteOptions::default()).await,
            Err(Error::OffsetOverflow)
        ));
        assert!(matches!(
            blob.resize(last + 1).await,
            Err(Error::OffsetOverflow)
        ));

        // The last valid range spends the scripted draw on an injected fault.
        assert!(matches!(
            blob.read_at(last - 1, 1, options).await,
            Err(Error::Io(_))
        ));

        // Nothing reached the wrapped blob.
        let recorded = recordings.snapshot();
        assert!(recorded.reads.is_empty() && recorded.writes.is_empty());
        assert_eq!(blob.size.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_invalid_names_reject_before_namespace_faults() {
        let h = Harness::new(
            Config::default()
                .open(probability!(1.0))
                .remove(probability!(1.0))
                .scan(probability!(1.0)),
        );
        let long_partition = "p".repeat(256);
        let long_name = [0xab; 128];

        assert!(matches!(
            h.storage.open("bad/partition", b"").await,
            Err(Error::PartitionNameInvalid(_))
        ));
        assert!(matches!(
            h.storage.open("partition", b"").await,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            h.storage.open(&long_partition, b"blob").await,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            h.storage.remove("partition", Some(b"")).await,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            h.storage.remove("partition", Some(&long_name)).await,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            h.storage.scan(&long_partition).await,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput
        ));
    }

    #[tokio::test]
    #[should_panic(expected = "read length exceeds buffer capacity")]
    async fn test_read_fault_cannot_mask_insufficient_capacity() {
        let h = Harness::new(Config::default().read(probability!(1.0)));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        let _ = blob
            .read_at_buf(u64::MAX, 1, IoBufMut::default(), ReadOptions::default())
            .await;
    }

    #[test]
    fn test_invalid_reads_do_not_sample_faults() {
        deterministic::Runner::default().start(|_| async {
            // The first sample lets a read through and the second injects a fault. The script
            // covers fault draws only, so mutations apply in call order.
            let rng: BoxDynRng = ScriptedRng::new([u64::MAX, 0, 0]).into();
            let storage = Storage::new(
                MemStorage::new(),
                Arc::new(Mutex::new(rng)),
                Arc::new(RwLock::new(
                    Config::default()
                        .reorder(probability!(0.0))
                        .read(probability!(0.5)),
                )),
            );
            let (blob, _) = storage.open("partition", b"test").await.unwrap();
            blob.write_at(0, b"data", WriteOptions::default())
                .await
                .unwrap();

            let options = ReadOptions::default();
            // Empty reads still validate their start, but never consume a fault sample.
            assert!(blob.read_at(5, 0, options).await.unwrap().is_empty());
            assert!(matches!(
                blob.read_at(u64::MAX, 0, options).await,
                Err(Error::OffsetOverflow)
            ));
            assert!(
                blob.read_at_buf(5, 0, IoBufMut::with_capacity(4), options)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(matches!(
                blob.read_at_buf(u64::MAX, 0, IoBufMut::default(), options)
                    .await,
                Err(Error::OffsetOverflow)
            ));
            assert!(matches!(
                blob.read_at(u64::MAX, 4, options).await,
                Err(Error::OffsetOverflow)
            ));
            assert!(matches!(
                blob.read_at_buf(u64::MAX, 4, IoBufMut::with_capacity(4), options)
                    .await,
                Err(Error::OffsetOverflow)
            ));
            let read = blob.read_at(0, 4, options).await.unwrap();
            assert_eq!(read.coalesce(), b"data");
            assert!(matches!(
                blob.read_at_buf(0, 4, IoBufMut::with_capacity(4), options)
                    .await,
                Err(Error::Io(_))
            ));
        });
    }

    #[tokio::test]
    async fn test_faulty_storage_open_always_fails() {
        let h = Harness::new(Config::default().open(probability!(1.0)));

        assert!(matches!(
            h.storage.open("partition", b"test").await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn test_partition_removal_preserves_unrelated_crash_writes() {
        // Retain every unsynced write so crash replay exposes evidence lost during removal.
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (a, _) = h.storage.open("removed", b"a").await.unwrap();
        let (b, _) = h.storage.open("removed", b"b").await.unwrap();
        let (kept, _) = h.storage.open("kept", b"blob").await.unwrap();

        // Interleave both removed blobs with two distinct retained ranges.
        for (blob, offset, bytes) in [
            (&a, 0, b"one"),
            (&kept, 0, b"old"),
            (&b, 0, b"two"),
            (&kept, 3, b"new"),
        ] {
            blob.write_at(offset, bytes.as_slice(), WriteOptions::default())
                .await
                .unwrap();
        }
        drop((a, b, kept));

        // Retirement must remove both names' evidence and leave exactly the kept writes.
        h.storage.remove("removed", None).await.unwrap();
        assert_eq!(h.storage.pending.lock().len(), 2);
        h.storage.crash().unwrap();

        // Replay preserves both ranges in the surviving partition and cannot revive removed names.
        assert!(matches!(
            h.inner.scan("removed").await,
            Err(Error::PartitionMissing(_))
        ));
        let (kept, len) = h.inner.open("kept", b"blob").await.unwrap();
        assert_eq!(len, 6);
        assert_eq!(
            kept.read_at(0, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"oldnew"
        );
    }

    #[tokio::test]
    async fn test_faulty_storage_remove_always_fails() {
        let h = Harness::new(Config::default());

        // Create a blob first
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"data".to_vec(), WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        drop(blob);

        // Enable remove faults
        h.config.write().remove_rate = Some(probability!(1.0));

        assert!(matches!(
            h.storage.remove("partition", Some(b"test")).await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn test_faulty_storage_scan_always_fails() {
        let h = Harness::new(Config::default());

        // Create some blobs first
        for i in 0..3 {
            let name = format!("blob{i}");
            let (blob, _) = h.storage.open("partition", name.as_bytes()).await.unwrap();
            blob.write_at(0, b"data".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
        }

        // Enable scan faults
        h.config.write().scan_rate = Some(probability!(1.0));

        assert!(matches!(
            h.storage.scan("partition").await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn test_faulty_storage_determinism() {
        async fn run_ops(seed: u64, rate: Probability) -> Vec<bool> {
            let h = Harness::with_seed(seed, Config::default().open(rate));
            let mut results = Vec::new();
            for i in 0..20 {
                let name = format!("blob{i}");
                results.push(h.storage.open("partition", name.as_bytes()).await.is_ok());
            }
            results
        }

        let results1 = run_ops(42, probability!(0.5)).await;
        let results2 = run_ops(42, probability!(0.5)).await;
        assert_eq!(results1, results2, "Same seed should produce same results");

        let results3 = run_ops(999, probability!(0.5)).await;
        assert_ne!(
            results1, results3,
            "Different seeds should produce different results"
        );
    }

    #[tokio::test]
    async fn test_faulty_storage_rate_for() {
        let config = Config::default()
            .open(probability!(0.1))
            .write(WriteConfig {
                failure_rate: probability!(0.3),
                retention_rate: probability!(0.4),
                mode: PartialWriteMode::Subset,
            })
            .resize(ResizeConfig {
                failure_rate: probability!(0.7),
                partial_rate: probability!(0.8),
            })
            .sync(probability!(0.9));

        assert_eq!(config.rate_for(Op::Open), probability!(0.1));
        assert_eq!(config.write_rate.unwrap().failure_rate, probability!(0.3));
        assert_eq!(config.resize_rate.unwrap().failure_rate, probability!(0.7));
        assert_eq!(config.rate_for(Op::Sync), probability!(0.9));
    }

    #[tokio::test]
    async fn test_faulty_storage_dynamic_config() {
        let h = Harness::new(Config::default());

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.sync().await.unwrap();

        h.config.write().sync_rate = Some(probability!(1.0));
        assert!(matches!(blob.sync().await, Err(Error::Io(_))));

        h.config.write().sync_rate = Some(probability!(0.0));
        blob.sync().await.unwrap();
    }

    #[tokio::test]
    async fn test_write_retention_is_snapshotted_and_replayed_in_order() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.write_at(0, b"........", WriteOptions::SYNC)
            .await
            .unwrap();

        blob.write_at(0, b"AB", WriteOptions::default())
            .await
            .unwrap();
        h.config.write().write_rate = None;
        blob.write_at(2, b"CD", WriteOptions::default())
            .await
            .unwrap();
        h.config.write().write_rate = Some(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        });
        blob.write_at(1, b"XY", WriteOptions::default())
            .await
            .unwrap();
        h.config.write().write_rate = None;

        h.storage.crash().unwrap();
        let (durable, _) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(
            durable
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"AXY....."
        );

        durable.write_at(0, b"Q", WriteOptions::SYNC).await.unwrap();
        h.storage.crash().unwrap();
        let (durable, _) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(
            durable
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"QXY....."
        );
    }

    #[tokio::test]
    async fn test_random_crash_write_is_deterministic_and_inclusive() {
        let first = run_random_crash(12345, 64).await;
        let second = run_random_crash(12345, 64).await;
        let different = run_random_crash(54321, 64).await;
        assert_eq!(first, second);
        assert_ne!(first, different);
        assert!(first.contains(&0));
        assert!(first.contains(&1));

        let mut saw_empty = false;
        let mut saw_full = false;
        for seed in 0..64 {
            match run_random_crash(seed, 1).await.as_slice() {
                [0] => saw_empty = true,
                [1] => saw_full = true,
                other => panic!("unexpected one-byte crash result: {other:?}"),
            }
        }
        assert!(saw_empty && saw_full);
    }

    #[tokio::test]
    async fn failed_partial_write_does_not_barrier_prior_crash_writes() {
        for partial_write_mode in [PartialWriteMode::Prefix, PartialWriteMode::Subset] {
            let mut saw_old = false;
            let mut saw_new = false;
            for seed in 0..64 {
                let h = Harness::with_seed(
                    seed,
                    Config::default().write(WriteConfig {
                        failure_rate: probability!(0.0),
                        retention_rate: probability!(0.5),
                        mode: PartialWriteMode::Subset,
                    }),
                );
                let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
                blob.write_at(0, b"......", WriteOptions::SYNC)
                    .await
                    .unwrap();
                blob.write_at(0, b"AAAA", WriteOptions::default())
                    .await
                    .unwrap();
                {
                    let mut config = h.config.write();
                    config.write_rate = Some(WriteConfig {
                        failure_rate: probability!(1.0),
                        retention_rate: probability!(0.5),
                        mode: partial_write_mode,
                    });
                }

                assert!(
                    blob.write_at(4, b"XY", WriteOptions::default())
                        .await
                        .is_err()
                );
                h.storage.crash().unwrap();

                let (durable, _) = h.inner.open("partition", b"test").await.unwrap();
                let durable = durable
                    .read_at(0, 4, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce();
                saw_old |= durable.as_ref().contains(&b'.');
                saw_new |= durable.as_ref().contains(&b'A');
            }
            assert!(saw_old && saw_new);
        }
    }

    #[tokio::test]
    async fn failed_partial_resize_does_not_barrier_prior_crash_writes() {
        let mut saw_old = false;
        let mut saw_new = false;
        for seed in 0..64 {
            let h = Harness::with_seed(
                seed,
                Config::default().write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(0.5),
                    mode: PartialWriteMode::Subset,
                }),
            );
            let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
            blob.write_at(0, b"......", WriteOptions::SYNC)
                .await
                .unwrap();
            blob.write_at(0, b"AAAA", WriteOptions::default())
                .await
                .unwrap();
            {
                let mut config = h.config.write();
                config.resize_rate = Some(ResizeConfig {
                    failure_rate: probability!(1.0),
                    partial_rate: probability!(1.0),
                });
            }

            assert!(blob.resize(8).await.is_err());
            h.storage.crash().unwrap();

            let (durable, len) = h.inner.open("partition", b"test").await.unwrap();
            assert_eq!(len, 7);
            let durable = durable
                .read_at(0, 4, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            saw_old |= durable.as_ref().contains(&b'.');
            saw_new |= durable.as_ref().contains(&b'A');
        }
        assert!(saw_old && saw_new);
    }

    #[tokio::test]
    async fn test_crash_journal_clears_only_after_completed_durability() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(1.0),
            mode: PartialWriteMode::Prefix,
        }));
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();

        blob.write_at(0, b"a", WriteOptions::default())
            .await
            .unwrap();
        assert_eq!(h.storage.pending.lock().len(), 1);
        h.config.write().sync_rate = Some(probability!(1.0));
        assert!(matches!(blob.sync().await, Err(Error::Io(_))));
        assert_eq!(h.storage.pending.lock().len(), 1);

        h.config.write().sync_rate = None;
        blob.sync().await.unwrap();
        assert!(h.storage.pending.lock().is_empty());

        let (other, _) = h.storage.open("partition", b"other").await.unwrap();
        blob.write_at(0, b"b", WriteOptions::default())
            .await
            .unwrap();
        other
            .write_at(0, b"x", WriteOptions::default())
            .await
            .unwrap();
        assert_eq!(h.storage.pending.lock().len(), 2);
        blob.sync().await.unwrap();
        assert_eq!(h.storage.pending.lock().len(), 1);
        other.sync().await.unwrap();
        assert!(h.storage.pending.lock().is_empty());

        blob.write_at(0, b"b", WriteOptions::default())
            .await
            .unwrap();
        assert_eq!(h.storage.pending.lock().len(), 1);
        blob.start_sync().await.await.unwrap();
        assert!(h.storage.pending.lock().is_empty());

        blob.write_at(0, b"c", WriteOptions::default())
            .await
            .unwrap();
        assert_eq!(h.storage.pending.lock().len(), 1);
        blob.write_at(0, b"d", WriteOptions::SYNC).await.unwrap();
        assert!(h.storage.pending.lock().is_empty());
    }

    #[tokio::test]
    async fn test_sync_failure_journals_the_successful_inner_write() {
        let h = Harness::new(
            Config::default()
                .write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                })
                .sync(probability!(1.0)),
        );
        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        assert!(matches!(
            blob.write_at(0, b"data", WriteOptions::SYNC).await,
            Err(Error::Io(_))
        ));
        assert_eq!(h.storage.pending.lock().len(), 1);

        h.storage.crash().unwrap();
        let (durable, len) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(len, 4);
        assert_eq!(
            durable
                .read_at(0, 4, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"data"
        );
    }

    #[tokio::test]
    async fn test_faulty_storage_zero_write_retention_preserves_nothing() {
        let h = Harness::new(Config::default().write(WriteConfig {
            failure_rate: probability!(1.0),
            retention_rate: probability!(0.0),
            mode: PartialWriteMode::Prefix,
        }));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        let data = b"hello world".to_vec();
        let result = blob
            .write_at(0, data.clone(), WriteOptions::default())
            .await;

        assert!(matches!(result, Err(Error::Io(_))));

        let (_, size) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(size, 0);
    }

    #[tokio::test]
    async fn test_faulty_storage_partial_write_subset_can_be_non_prefix() {
        let original = b"abcdefghijklmnop";
        let replacement = b"ABCDEFGHIJKLMNOP";
        let observed = run_subset_overwrite(42, original, replacement).await;

        let retained: Vec<_> = observed
            .iter()
            .zip(original)
            .zip(replacement)
            .map(|((&actual, &old), &new)| {
                assert!(actual == old || actual == new);
                actual == new
            })
            .collect();
        assert!(retained.iter().any(|&keep| keep));
        assert!(retained.iter().any(|&keep| !keep));

        let mut omitted = false;
        let non_prefix = retained.into_iter().any(|keep| {
            if keep {
                omitted
            } else {
                omitted = true;
                false
            }
        });
        assert!(non_prefix, "expected a retained byte after an omitted byte");
    }

    #[tokio::test]
    async fn test_faulty_storage_write_retention_rate_endpoints() {
        for (retention_rate, expected) in [
            (probability!(0.0), b"old".as_slice()),
            (probability!(1.0), b"new".as_slice()),
        ] {
            for mode in [PartialWriteMode::Prefix, PartialWriteMode::Subset] {
                let failed = Harness::new(Config::default().write(WriteConfig {
                    failure_rate: probability!(1.0),
                    retention_rate,
                    mode,
                }));
                let (blob, _) = failed.storage.open("partition", b"failed").await.unwrap();
                blob.write_at(0, b"new", WriteOptions::SYNC)
                    .await
                    .unwrap_err();
                let (durable, len) = failed.inner.open("partition", b"failed").await.unwrap();
                if retention_rate.is_one() {
                    assert_eq!(len, 3);
                    assert_eq!(
                        durable
                            .read_at(0, 3, ReadOptions::default())
                            .await
                            .unwrap()
                            .coalesce(),
                        expected
                    );
                } else {
                    assert_eq!(len, 0);
                }

                let crashed = Harness::new(Config::default().write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate,
                    mode,
                }));
                let (blob, _) = crashed.storage.open("partition", b"crashed").await.unwrap();
                blob.write_at(0, b"old", WriteOptions::SYNC).await.unwrap();
                blob.write_at(0, b"new", WriteOptions::default())
                    .await
                    .unwrap();
                crashed.storage.crash().unwrap();
                let (durable, len) = crashed.inner.open("partition", b"crashed").await.unwrap();
                assert_eq!(len, 3);
                assert_eq!(
                    durable
                        .read_at(0, 3, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce(),
                    expected
                );
            }
        }
    }

    #[tokio::test]
    async fn test_faulty_storage_partial_write_subset_same_seed_is_deterministic() {
        let original = vec![0x11; 64];
        let replacement = vec![0xAA; 64];

        let first = run_subset_overwrite(12345, &original, &replacement).await;
        let second = run_subset_overwrite(12345, &original, &replacement).await;

        assert_eq!(first, second);
        assert!(first.contains(&0x11));
        assert!(first.contains(&0xAA));
    }

    #[tokio::test]
    async fn test_faulty_storage_partial_resize_grow() {
        let h = Harness::new(Config::default().resize(ResizeConfig {
            failure_rate: probability!(1.0),
            partial_rate: probability!(1.0),
        }));

        let (blob, initial_size) = h.storage.open("partition", b"test").await.unwrap();
        assert_eq!(initial_size, 0);

        let target_size = 100u64;
        let result = blob.resize(target_size).await;

        assert!(matches!(result, Err(Error::Io(_))));
        h.storage.crash().unwrap();

        let (_, actual_size) = h.inner.open("partition", b"test").await.unwrap();
        assert!(
            actual_size > 0 && actual_size < target_size,
            "Expected partial resize: size {actual_size} should be between 0 and {target_size}"
        );
    }

    #[tokio::test]
    async fn test_faulty_storage_partial_resize_shrink() {
        let h = Harness::new(Config::default());

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        blob.resize(100).await.unwrap();
        blob.sync().await.unwrap();

        {
            let mut cfg = h.config.write();
            cfg.resize_rate = Some(ResizeConfig {
                failure_rate: probability!(1.0),
                partial_rate: probability!(1.0),
            });
        }

        let target_size = 10u64;
        let result = blob.resize(target_size).await;

        assert!(matches!(result, Err(Error::Io(_))));
        h.storage.crash().unwrap();

        let (_, actual_size) = h.inner.open("partition", b"test").await.unwrap();
        assert!(
            actual_size > target_size && actual_size < 100,
            "Expected partial shrink: size {actual_size} should be between {target_size} and 100"
        );
    }

    #[tokio::test]
    async fn test_faulty_storage_partial_resize_disabled() {
        let h = Harness::new(Config::default().resize(ResizeConfig {
            failure_rate: probability!(1.0),
            partial_rate: probability!(0.0),
        }));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        let result = blob.resize(100).await;

        assert!(matches!(result, Err(Error::Io(_))));

        let (_, size) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(size, 0, "Expected no resize when partial rate is 0");
    }

    #[tokio::test]
    async fn test_faulty_storage_partial_resize_same_size() {
        let h = Harness::new(Config::default().resize(ResizeConfig {
            failure_rate: probability!(1.0),
            partial_rate: probability!(1.0),
        }));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        let result = blob.resize(0).await;

        assert!(matches!(result, Err(Error::Io(_))));

        let (_, size) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(size, 0);
    }

    #[tokio::test]
    async fn test_faulty_storage_partial_resize_after_write_extends() {
        let h = Harness::new(Config::default());

        let (blob, initial_size) = h.storage.open("partition", b"test").await.unwrap();
        assert_eq!(initial_size, 0);

        blob.write_at(0, vec![0xABu8; 50], WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();

        let (_, size_after_write) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(size_after_write, 50);

        {
            let mut cfg = h.config.write();
            cfg.resize_rate = Some(ResizeConfig {
                failure_rate: probability!(1.0),
                partial_rate: probability!(1.0),
            });
        }

        let target_size = 10u64;
        let result = blob.resize(target_size).await;

        assert!(matches!(result, Err(Error::Io(_))));
        h.storage.crash().unwrap();

        let (_, actual_size) = h.inner.open("partition", b"test").await.unwrap();
        assert!(
            actual_size > target_size && actual_size < 50,
            "Expected partial shrink from 50: size {actual_size} should be between {target_size} and 50"
        );
    }

    #[tokio::test]
    async fn test_faulty_storage_partial_resize_one_byte_difference() {
        let h = Harness::new(Config::default().resize(ResizeConfig {
            failure_rate: probability!(1.0),
            partial_rate: probability!(1.0),
        }));

        let (blob, _) = h.storage.open("partition", b"test").await.unwrap();
        let result = blob.resize(1).await;

        assert!(matches!(result, Err(Error::Io(_))));

        let (_, size) = h.inner.open("partition", b"test").await.unwrap();
        assert_eq!(size, 0);
    }

    /// Run `f` on the deterministic runtime with seed `seed` and mutations reordered at `rate`.
    fn run_reordered<F, Fut, T>(seed: u64, rate: Probability, f: F) -> T
    where
        F: FnOnce(deterministic::Context) -> Fut,
        Fut: Future<Output = T>,
    {
        let cfg = deterministic::Config::default()
            .with_seed(seed)
            .with_storage_fault_config(Config::default().reorder(rate));
        deterministic::Runner::new(cfg).start(f)
    }

    #[test]
    fn test_reorder_lands_concurrent_writes_in_any_order() {
        // Two writes to one range pending at once. Without reordering the later call always
        // wins, and with it either may land last.
        let last_writer = |rate| {
            (0..32)
                .map(|seed| {
                    run_reordered(seed, rate, |context| async move {
                        let (blob, _) = context.open("partition", b"blob").await.unwrap();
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
        assert_eq!(last_writer(probability!(0.0)), HashSet::from([2]));
        assert_eq!(last_writer(probability!(0.5)), HashSet::from([1, 2]));
    }

    #[test]
    fn test_reorder_lands_dropped_resize_after_later_sync() {
        // A resize polled once and dropped stays accepted. Verify both outcomes: it lands before
        // the write+sync (leaving 4 bytes) or lands after sync returned (4 durable bytes at sync,
        // then truncated on live reads).
        let outcomes: HashSet<_> = (0..32)
            .map(|seed| {
                run_reordered(seed, probability!(0.5), |context| async move {
                    let (blob, _) = context.open("partition", b"blob").await.unwrap();
                    let mut resize = Box::pin(blob.resize(0));
                    let _ = futures::poll!(resize.as_mut());
                    drop(resize);

                    blob.write_at(0, vec![7u8; 4], WriteOptions::default())
                        .await
                        .unwrap();
                    blob.sync().await.unwrap();
                    let durable_after_sync = context.logical_blob("partition", b"blob").unwrap();

                    // Later calls drive any still-pending resize until it lands.
                    let mut truncated = false;
                    for _ in 0..64 {
                        if blob.read_at(0, 4, ReadOptions::default()).await.is_err() {
                            truncated = true;
                            break;
                        }
                    }
                    if durable_after_sync.len() == 4 && truncated {
                        "after_sync"
                    } else if durable_after_sync.len() == 4 && !truncated {
                        "before_write"
                    } else {
                        "before_sync"
                    }
                })
            })
            .collect();
        assert!(outcomes.contains("after_sync"));
        assert!(outcomes.contains("before_write"));
    }

    #[test]
    fn test_read_observes_pending_mutations_monotonically() {
        // Concurrent reads see a pending write or resize either before or after it takes effect,
        // and never revert once observed.
        let mut saw_before_write = false;
        let mut saw_after_write = false;
        let mut saw_before_shrink = false;
        let mut saw_after_shrink = false;
        for seed in 0..64 {
            let (before_w, after_w, before_s, after_s) =
                run_reordered(seed, probability!(0.5), |context| async move {
                    let (blob, _) = context.open("partition", b"blob").await.unwrap();
                    blob.write_at(0, b"oooooooo", WriteOptions::SYNC)
                        .await
                        .unwrap();

                    let mut write =
                        Box::pin(blob.write_at(0, b"nnnnnnnn", WriteOptions::default()));
                    let written = futures::poll!(write.as_mut());
                    let mut observed_new = false;
                    let mut saw_old = false;
                    let mut saw_new = false;
                    for _ in 0..8 {
                        let read = blob.read_at(0, 8, ReadOptions::default()).await.unwrap();
                        let bytes = read.coalesce();
                        if bytes.as_ref() == b"nnnnnnnn" {
                            observed_new = true;
                            saw_new = true;
                        } else {
                            assert_eq!(bytes.as_ref(), b"oooooooo");
                            assert!(
                                !observed_new,
                                "read regressed after observing pending write"
                            );
                            saw_old = true;
                        }
                    }
                    if written.is_pending() {
                        write.await.unwrap();
                    }

                    let mut resize = Box::pin(blob.resize(2));
                    let resized = futures::poll!(resize.as_mut());
                    let mut observed_shrink = false;
                    let mut saw_pre_shrink = false;
                    let mut saw_post_shrink = false;
                    for _ in 0..8 {
                        match blob.read_at(0, 8, ReadOptions::default()).await {
                            Err(Error::BlobInsufficientLength) => {
                                observed_shrink = true;
                                saw_post_shrink = true;
                            }
                            Ok(_) => {
                                assert!(
                                    !observed_shrink,
                                    "read regressed after observing pending shrink"
                                );
                                saw_pre_shrink = true;
                            }
                            Err(err) => panic!("unexpected read error: {err}"),
                        }
                    }
                    if resized.is_pending() {
                        resize.await.unwrap();
                    }
                    (saw_old, saw_new, saw_pre_shrink, saw_post_shrink)
                });
            saw_before_write |= before_w;
            saw_after_write |= after_w;
            saw_before_shrink |= before_s;
            saw_after_shrink |= after_s;
        }
        assert!(saw_before_write && saw_after_write);
        assert!(saw_before_shrink && saw_after_shrink);
    }

    #[tokio::test]
    async fn test_reorder_isolates_removed_generation_from_reopened_blob() {
        let h = Harness::new(Config::default().reorder(probability!(0.999)));
        let (old, _) = h.storage.open("partition", b"blob").await.unwrap();
        h.storage.remove("partition", Some(b"blob")).await.unwrap();

        // Defer a SYNC write on the removed handle. Reopening the same name must not settle or
        // observe the removed generation's pending mutation.
        let mut old_write = Box::pin(old.write_at(0, b"EVIL", WriteOptions::SYNC));
        assert!(futures::poll!(old_write.as_mut()).is_pending());
        drop(old_write);
        assert_eq!(h.storage.accepted.lock().len(), 1);

        let (new, len) = h.storage.open("partition", b"blob").await.unwrap();
        assert_eq!(len, 0);
        assert_eq!(
            h.storage.accepted.lock().len(),
            1,
            "opening a new generation must not force-settle a removed handle's pending work"
        );
        assert!(matches!(
            new.read_at(0, 4, ReadOptions::default()).await,
            Err(Error::BlobInsufficientLength)
        ));
        drop((old, new));
    }

    #[tokio::test]
    async fn test_reorder_open_applies_pending_mutations_first() {
        let h = Harness::new(Config::default().reorder(probability!(0.999)));
        let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();
        let mut write = Box::pin(blob.write_at(0, b"kept", WriteOptions::SYNC));
        assert!(futures::poll!(write.as_mut()).is_pending());
        drop(write);
        drop(blob);
        assert_eq!(h.storage.accepted.lock().len(), 1);

        // Reopening the same generation applies the deferred SYNC write first so its bytes are
        // durable and visible to the new handle.
        let (blob, len) = h.storage.open("partition", b"blob").await.unwrap();
        assert!(h.storage.accepted.lock().is_empty());
        assert_eq!(len, 4);
        assert_eq!(
            blob.read_at(0, 4, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"kept"
        );
        drop(blob);
    }

    #[test]
    fn test_reorder_open_shuffles_multiple_pending_mutations() {
        let outcomes: HashSet<_> = (0..32)
            .map(|seed| {
                let h = Harness::with_seed(seed, Config::default().reorder(probability!(0.999)));
                block_on(async {
                    let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();
                    let mut w1 = Box::pin(blob.write_at(0, b"aaaa", WriteOptions::SYNC));
                    let mut w2 = Box::pin(blob.write_at(0, b"bbbb", WriteOptions::SYNC));
                    let _ = futures::poll!(w1.as_mut());
                    let _ = futures::poll!(w2.as_mut());
                    drop((w1, w2));
                    drop(blob);

                    let (reopened, len) = h.storage.open("partition", b"blob").await.unwrap();
                    assert_eq!(len, 4);
                    reopened
                        .read_at(0, 4, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce()
                        .as_ref()[0]
                })
            })
            .collect();
        assert_eq!(outcomes, HashSet::from(*b"ab"));
    }

    #[tokio::test]
    async fn test_empty_and_overflow_reads_do_not_drive_pending_or_draw_rng() {
        // Script only one deferral draw (0 < 0.5) for the write. Any extra RNG draw from empty or
        // overflowing reads panics the exhausted ScriptedRng.
        let h = Harness::with_rng(
            Box::new(ScriptedRng::new([0])),
            Config::default()
                .reorder(probability!(0.5))
                .read(probability!(0.5)),
        );
        let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();
        let mut write = Box::pin(blob.write_at(0, b"data", WriteOptions::default()));
        assert!(futures::poll!(write.as_mut()).is_pending());
        drop(write);
        assert_eq!(h.storage.accepted.lock().len(), 1);

        let empty = blob.read_at(0, 0, ReadOptions::default()).await.unwrap();
        assert!(empty.is_empty());
        assert!(matches!(
            blob.read_at(i64::MAX as u64, 1, ReadOptions::default())
                .await,
            Err(Error::OffsetOverflow)
        ));
        assert_eq!(h.storage.accepted.lock().len(), 1);
    }

    #[tokio::test]
    async fn test_deferred_write_uses_issue_time_fault_policy() {
        let h = Harness::with_rng(
            Box::new(ScriptedRng::new([0, u64::MAX])),
            Config::default()
                .reorder(probability!(0.5))
                .write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                }),
        );
        let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();
        let mut write = Box::pin(blob.write_at(0, b"data", WriteOptions::default()));
        assert!(futures::poll!(write.as_mut()).is_pending());
        drop(write);

        // Clearing write_rate after acceptance must not strip the issue-time retention policy.
        h.config.write().write_rate = None;
        let _ = blob.read_at(0, 4, ReadOptions::default()).await;
        h.storage.crash().unwrap();

        let (durable, len) = h.inner.open("partition", b"blob").await.unwrap();
        assert_eq!(len, 4);
        assert_eq!(
            durable
                .read_at(0, 4, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"data"
        );
    }

    #[tokio::test]
    async fn test_reorder_crash_discards_pending_mutations() {
        let h = Harness::new(
            Config::default()
                .reorder(probability!(0.999))
                .write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                }),
        );
        let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();
        let mut write = Box::pin(blob.write_at(0, b"lost", WriteOptions::default()));
        assert!(futures::poll!(write.as_mut()).is_pending());
        drop(write);
        assert_eq!(h.storage.accepted.lock().len(), 1);

        // The write never took effect, so the crash has nothing of it to retain.
        h.storage.crash().unwrap();
        assert!(h.storage.accepted.lock().is_empty());
        let (_, len) = h.inner.open("partition", b"blob").await.unwrap();
        assert_eq!(len, 0);
    }

    #[tokio::test]
    async fn test_reorder_pending_mutation_is_freed_with_its_storage() {
        let h = Harness::new(Config::default().reorder(probability!(0.999)));
        let (blob, _) = h.storage.open("partition", b"blob").await.unwrap();
        let mut write = Box::pin(blob.write_at(0, b"data", WriteOptions::default()));
        assert!(futures::poll!(write.as_mut()).is_pending());
        drop(write);
        drop(blob);

        // Without a crash or reopen the mutation stays pending, but nothing it holds keeps the
        // list of accepted mutations, and so the mutation itself, alive.
        let pending = Arc::downgrade(&h.storage.accepted.lock()[0].result);
        drop(h);
        assert!(pending.upgrade().is_none());
    }

    #[test]
    #[should_panic(expected = "storage reorder rate must be less than one")]
    fn test_invalid_reorder_rate_in_builder() {
        Config::default().reorder(probability!(1.0));
    }

    #[test]
    #[should_panic(expected = "storage reorder rate must be less than one")]
    fn test_invalid_reorder_rate_in_raw_config() {
        // A struct literal can bypass the builder.
        let h = Harness::new(Config {
            reorder_rate: probability!(1.0),
            ..Default::default()
        });
        let (blob, _) = block_on(h.storage.open("partition", b"blob")).unwrap();
        let _ = block_on(blob.resize(1));
    }
}
