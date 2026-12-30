//! Storage faults for the composable input format: storage I/O errors and a bit flip in a closed
//! blob, on the storage of one victim validator. [`StorageIoExt`] draws a run's
//! [`StorageIoPlan`] (`specs/composable-fuzz-input-format.md`, Section 3.16); a
//! [`StorageFaultController`] carries the plan's fault state through the run, and a
//! [`StorageFaultContext`] fails the victim's storage operations while the controller is
//! armed. A controller's victim is one partition, the Simplex voter journal
//! ([`StorageFaultController::new`]), or every partition under a set of prefixes, the
//! storage of a Marshal node ([`StorageFaultController::new_prefixes`]). A committee of seven
//! with two Byzantine validators can take a second victim with a plan of its own
//! ([`StorageIoPlan::draw_second`]); each victim has its own controller.
//!
//! A plan has one of four modes:
//!
//! - [`StorageIoMode::Off`]: no fault; the run is the one it would be without the extension.
//! - [`StorageIoMode::IoError`]: from a drawn episode step on, the victim's operations of a drawn
//!   class fail at a drawn rate. The victim must stop on the first one; the driver restarts it
//!   on its durable storage.
//! - [`StorageIoMode::Bitflip`]: at the victim's first crash from a drawn step on, one bit of a
//!   non-final page of one of its closed journal blobs flips. A read of the journal must then
//!   fail or return the records it held before the flip as [`judge_journal_replay`] allows, and
//!   the victim stays down.
//! - [`StorageIoMode::IoErrorOnRestart`]: at the victim's first restart from a drawn step on, the
//!   driver runs three incarnations on its storage. It reads the crashed victim's voter journal
//!   as the ground truth ([`read_raw_journal`]), then restarts the victim with its opens, reads
//!   and scans failing at a drawn rate: the victim must stop if one failed, and the driver
//!   crashes it at the end of the stop window either way. A read of the journal after that crash
//!   must fail, and the victim then stays down, or keep the ground truth as
//!   [`judge_journal_readback`] allows; the driver then restarts the victim without faults.
//!
//! # Victim tasks and panics
//!
//! The engine stops on a storage failure by panicking in one of its tasks, so a driver with an
//! armed plan runs its runtime with caught panics. A fuzz binary's panic hook aborts before any
//! unwinding, so [`scope`] installs, once per process, a hook in front of it. Every task spawned
//! through the victim's [`StorageFaultContext`] is a victim task, and an injected failure is
//! delivered to the poll of the victim task that receives it. The hook lets a panic unwind into
//! the runtime only when it comes from a poll that received an injected failure: the failing
//! storage call's caller panics before the poll ends. A failed [`Blob::start_sync`] or
//! [`Blob::start_read_many`] delivers its failure when its handle is awaited. Every other panic,
//! also a later one of the task that received a failure, goes to the previous hook, which in a
//! fuzz binary aborts; [`take_stray_panic`] reports it to a driver whose previous hook returns.
//! While [`StorageFaultController::set_accept_victim_panics`] is set, for a victim restarted on
//! storage that a flip corrupted, the hook also lets a victim task's panic unwind when its
//! message holds one of the errors of [`StorageFaultController::set_corruption_errors`] or is
//! one of the stops of [`StorageFaultController::set_corruption_stops`]. With
//! [`StorageFaultController::set_accept_after_delivery`], it also lets a victim task's panic
//! unwind when its message carries the exact error of a failure delivered to the victim's
//! incarnation. A victim panic with any other message, such as a failed assertion or an index
//! out of bounds, stays stray. With
//! [`StorageFaultController::set_accept_carried_failures`], it also lets unwind, in that
//! incarnation, a panic of any task whose message carries a delivered failure's exact error.
//! Outside a [`scope`] the hook only forwards.
//!
//! [`scope_many`] puts several controllers in force at once, one per victim. Each judges only
//! the panics of its own victim: a panic in a victim poll counts against the controller whose
//! injected failure that poll received; without one, only the controller of the victim context
//! that spawned the task may accept it as a later stop. A carried failure counts against the
//! controller that delivered it. So a failure one victim received never excuses a panic of the
//! other.
//!
//! # The engine's storage stack
//!
//! [`engine_storage`] puts [`StorageFaultContext`] outermost, over the sampled delays of
//! [`crate::storage_latency`], the suspended syncs of [`crate::yielding_sync`] and the tear shadow
//! of [`crate::single_node_tear`]. Each storage call of the engine is faulted once, before it
//! reaches any of them: an operation it fails is not delayed, a failed write, including the
//! durability pass of a synced write, writes and records nothing, a failed sync fails before its
//! suspension, and the shadow's own reads are never faulted. A started read is the exception: it
//! draws its failure when its handle is awaited, after any delay of it and the wrapped read.
//! [`wrap_context`] builds the same stack without the tear shadow, for each storage-owning part
//! of a Marshal node.

use crate::{
    JOURNAL_RELEASE_PASSES, JournalRecord, PAGE_CACHE_SIZE, PAGE_SIZE,
    framing::{ConfigExtension, Draft},
    single_node_tear::TornShadowContext,
    storage_latency::StorageLatencyContext,
    yielding_sync::YieldingSyncContext,
};
use bytes::BufMut;
use commonware_codec::{Buf as CodecBuf, EncodeSize, Error as CodecError, Read, Write};
use commonware_runtime::{
    Blob, BlobVersion, Clock, Error, Handle, IoBufs, IoBufsMut, Metrics, Name, ReadOptions,
    Spawner, Storage, Supervisor, WriteOptions,
    buffer::paged::{CHECKSUM_SIZE, CacheRef},
    deterministic, reschedule,
    signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use commonware_storage::journal::{
    Error as JournalError,
    segmented::variable::{Config as JournalConfig, Journal},
};
use commonware_utils::{
    FuzzRng, NZUsize,
    sync::{Mutex, Once},
};
use rand::{Rng as _, RngExt as _, TryCryptoRng, TryRng};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fmt,
    future::Future,
    io,
    ops::RangeInclusive,
    panic,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

/// The fallback tag of [`StorageIoExt`], also XORed into the bytes that seed a controller's
/// stream.
pub const STORAGE_IO_TAG: u8 = 0x22;

/// XORed into the bytes of the runtime tape that draw a second victim's plan
/// ([`StorageIoPlan::draw_second`]), and into those that seed its controller's stream.
pub const STORAGE_IO_SECOND_TAG: u8 = 0x5f;

/// The failure rates a plan picks from, in percent.
pub const RATES: [u8; 8] = [5, 10, 20, 35, 50, 75, 100, 100];

/// The size of a physical page of the voter journal: a logical page and its checksum record.
pub const PHYSICAL_PAGE_SIZE: u64 = PAGE_SIZE.get() as u64 + CHECKSUM_SIZE;

/// A set of storage operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ops(u8);

impl Ops {
    /// No operation.
    pub const NONE: Self = Self(0);
    /// [`Storage::open_versioned`].
    pub const OPEN: Self = Self(1 << 0);
    /// [`Blob::read_at`] (also through [`Blob::read_many`]), [`Blob::read_at_buf`] and
    /// [`Blob::start_read_many`].
    pub const READ: Self = Self(1 << 1);
    /// [`Blob::write_at`].
    pub const WRITE: Self = Self(1 << 2);
    /// [`Blob::sync`], [`Blob::start_sync`] and [`Blob::write_at`] with [`WriteOptions::SYNC`].
    pub const SYNC: Self = Self(1 << 3);
    /// [`Blob::resize`].
    pub const RESIZE: Self = Self(1 << 4);
    /// [`Storage::remove`], also each removal of [`Storage::start_remove_many`], which removes
    /// at once rather than when its handle is awaited.
    pub const REMOVE: Self = Self(1 << 5);
    /// [`Storage::scan`].
    pub const SCAN: Self = Self(1 << 6);
    /// Every operation.
    pub const ALL: Self = Self(0x7f);

    /// The operations of both sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every operation of `other` is in the set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The operation's names, in declaration order.
    const NAMES: [(Self, &'static str); 7] = [
        (Self::OPEN, "open"),
        (Self::READ, "read"),
        (Self::WRITE, "write"),
        (Self::SYNC, "sync"),
        (Self::RESIZE, "resize"),
        (Self::REMOVE, "remove"),
        (Self::SCAN, "scan"),
    ];
}

/// The operations joined by `+` in declaration order, `all` for every one and `none` for the
/// empty set.
impl fmt::Display for Ops {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::ALL {
            return f.write_str("all");
        }
        if *self == Self::NONE {
            return f.write_str("none");
        }
        let mut first = true;
        for (op, name) in Self::NAMES {
            if self.contains(op) {
                if !first {
                    f.write_str("+")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        Ok(())
    }
}

/// The operation classes of [`StorageIoMode::IoError`], by class selector.
pub const OP_CLASSES: [Ops; 8] = [
    Ops::READ,
    Ops::SYNC,
    Ops::WRITE,
    Ops::READ.union(Ops::SYNC),
    Ops::RESIZE.union(Ops::REMOVE),
    Ops::OPEN.union(Ops::SCAN),
    Ops::READ.union(Ops::WRITE).union(Ops::SYNC),
    Ops::ALL,
];

/// The operations [`StorageIoMode::IoErrorOnRestart`] fails: what a restart's journal replay
/// does.
pub const RESTART_OPS: Ops = Ops::OPEN.union(Ops::READ).union(Ops::SCAN);

/// What a plan does to the victim's storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageIoMode {
    /// No fault: mode selector `0..=3`.
    Off,
    /// I/O errors from the trigger step on: mode selector `4..=5`.
    IoError,
    /// A bit flip in a closed blob at a crash: mode selector `6`.
    Bitflip,
    /// I/O errors during a restart: mode selector `7`.
    IoErrorOnRestart,
}

/// The storage faults of a run (see the module documentation). The default plan is
/// [`StorageIoPlan::OFF`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageIoPlan {
    /// What the plan does.
    pub mode: StorageIoMode,
    /// The operations that fail.
    pub ops: Ops,
    /// The failure rate of each of them, in percent.
    pub rate: u8,
    /// Which correct validator is the victim ([`Self::victim`]).
    pub victim_select: u8,
    /// The first episode step the plan acts at.
    pub trigger_step: u8,
    /// The bit a flip toggles in its byte.
    pub bit: u8,
}

impl Default for StorageIoPlan {
    fn default() -> Self {
        Self::OFF
    }
}

impl StorageIoPlan {
    /// The plan of [`StorageIoMode::Off`].
    pub const OFF: Self = Self {
        mode: StorageIoMode::Off,
        ops: Ops::NONE,
        rate: 0,
        victim_select: 0,
        trigger_step: 0,
        bit: 0,
    };

    /// Whether the plan is the default one: no fault.
    pub fn is_mild(&self) -> bool {
        *self == Self::OFF
    }

    /// The index of the victim in a committee of `n` whose first `faults` are Byzantine: correct
    /// validator `victim_select % correct`, or `faults` when no validator is correct.
    pub const fn victim(&self, n: usize, faults: usize) -> usize {
        let correct = n.saturating_sub(faults);
        if correct == 0 {
            return faults;
        }
        faults + self.victim_select as usize % correct
    }

    /// The second victim of a run whose first victim has this plan, in a committee of `n` whose
    /// first `faults` are Byzantine, and its plan: `None` for an off plan, fewer than seven
    /// validators, fewer than two Byzantine ones, fewer than two correct ones or an empty
    /// `tape`. The plan is the one [`StorageIoExt`] resolves from two bytes of a [`FuzzRng`]
    /// over `tape`, each byte XORed with [`STORAGE_IO_SECOND_TAG`], so the input decodes as
    /// before; an off plan gives `None`. Its victim is correct validator `victim_select %
    /// (correct - 1)` of those other than the first victim.
    pub fn draw_second(&self, n: usize, faults: usize, tape: &[u8]) -> Option<(usize, Self)> {
        let correct = n.saturating_sub(faults);
        if self.is_mild() || n < 7 || faults < 2 || correct < 2 || tape.is_empty() {
            return None;
        }
        let mut raw = [0u8; 2];
        FuzzRng::new(
            tape.iter()
                .map(|byte| byte ^ STORAGE_IO_SECOND_TAG)
                .collect(),
        )
        .fill_bytes(&mut raw);
        let plan = StorageIoExt { raw }.resolve();
        if plan.is_mild() {
            return None;
        }
        let first = self.victim(n, faults);
        let mut second = faults + plan.victim_select as usize % (correct - 1);
        if second >= first {
            second += 1;
        }
        Some((second, plan))
    }
}

/// The storage fault vector, without spaces: `storage_io=default`,
/// `storage_io=io[ops=read+sync,rate=20%,victim=2,step=3]`,
/// `storage_io=bitflip[victim=1,step=2,bit=3]` or
/// `storage_io=restart_io[rate=50%,victim=0,step=1]`. The victim number is the plan's victim
/// selector.
impl fmt::Display for StorageIoPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            ops,
            rate,
            victim_select: victim,
            trigger_step: step,
            bit,
            ..
        } = *self;
        match self.mode {
            StorageIoMode::Off => f.write_str("storage_io=default"),
            StorageIoMode::IoError => write!(
                f,
                "storage_io=io[ops={ops},rate={rate}%,victim={victim},step={step}]"
            ),
            StorageIoMode::Bitflip => {
                write!(
                    f,
                    "storage_io=bitflip[victim={victim},step={step},bit={bit}]"
                )
            }
            StorageIoMode::IoErrorOnRestart => write!(
                f,
                "storage_io=restart_io[rate={rate}%,victim={victim},step={step}]"
            ),
        }
    }
}

/// The storage faults of a run (2 bytes), kept raw:
///
/// ```text
/// Byte 0: [ mode (3b: 0..2) | op class (3b: 3..5) | victim select (2b: 6..7) ]
/// Byte 1: [ rate (3b: 0..2) | trigger step (3b: 3..5) | bit select (2b: 6..7) ]
/// ```
///
/// The mode selector picks [`StorageIoMode`]: `0..=3` off, `4..=5` I/O errors, `6` bit flip,
/// `7` I/O errors on restart. The op class indexes [`OP_CLASSES`] and the rate [`RATES`]. An
/// I/O error plan uses the op class and the rate, a restart plan [`RESTART_OPS`] and the rate,
/// and a bit flip plan the bit select. An off plan ignores every other field. The all-zero bytes
/// are off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageIoExt {
    /// The two wire bytes.
    pub raw: [u8; 2],
}

impl StorageIoExt {
    /// The mode the bytes select.
    pub const fn mode(&self) -> StorageIoMode {
        match self.raw[0] & 0x07 {
            0..=3 => StorageIoMode::Off,
            4 | 5 => StorageIoMode::IoError,
            6 => StorageIoMode::Bitflip,
            _ => StorageIoMode::IoErrorOnRestart,
        }
    }

    /// The plan the bytes select.
    pub const fn resolve(&self) -> StorageIoPlan {
        let (first, second) = (self.raw[0], self.raw[1]);
        let rate = RATES[(second & 0x07) as usize];
        let victim_select = first >> 6;
        let trigger_step = (second >> 3) & 0x07;
        let mode = self.mode();
        let (ops, rate, bit) = match mode {
            StorageIoMode::Off => return StorageIoPlan::OFF,
            StorageIoMode::IoError => (OP_CLASSES[((first >> 3) & 0x07) as usize], rate, 0),
            StorageIoMode::Bitflip => (Ops::NONE, 0, second >> 6),
            StorageIoMode::IoErrorOnRestart => (RESTART_OPS, rate, 0),
        };
        StorageIoPlan {
            mode,
            ops,
            rate,
            victim_select,
            trigger_step,
            bit,
        }
    }
}

impl ConfigExtension for StorageIoExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = STORAGE_IO_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            raw: bytes[..Self::LEN]
                .try_into()
                .expect("two storage I/O bytes"),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[..Self::LEN].copy_from_slice(&self.raw);
    }

    fn fill(&self, draft: &mut Draft) {
        draft.storage_io = self.resolve();
    }
}

/// The partitions of a victim: one partition, or every partition of a set of prefixes.
enum VictimPartitions {
    /// Exactly this partition.
    Exact(String),
    /// Each prefix and every partition named `{prefix}-...`.
    Prefixes(Vec<String>),
}

/// The fault state of one run: the victim's partitions, whether and how their operations fail,
/// the stream the failures are drawn from, and what was injected into the victim's current
/// incarnation.
pub struct StorageFaultController {
    id: usize,
    victim: VictimPartitions,
    armed: AtomicBool,
    ops: AtomicU8,
    rate: AtomicU8,
    rng: Mutex<FuzzRng>,
    once: AtomicBool,
    swallow: AtomicBool,
    swallow_next: AtomicBool,
    injected: AtomicUsize,
    injected_total: AtomicUsize,
    failed_ops: AtomicU8,
    accepted_panics: AtomicUsize,
    carried_panics: AtomicUsize,
    observed: AtomicUsize,
    accept_victim_panics: AtomicBool,
    accept_after_delivery: AtomicBool,
    accept_carried: AtomicBool,
    carried: Mutex<Vec<String>>,
    corruption_errors: Mutex<&'static [&'static str]>,
    corruption_stops: Mutex<&'static [&'static str]>,
    opened: Mutex<BTreeSet<String>>,
    exempt: Mutex<Vec<(Ops, String)>>,
}

impl StorageFaultController {
    /// A disarmed controller for the victim on `victim_partition`, whose draws come from `tape`,
    /// each byte XORed with [`STORAGE_IO_TAG`], so they draw nothing from the runtime's stream.
    pub fn new(victim_partition: String, tape: &[u8]) -> Self {
        Self::with_victim(VictimPartitions::Exact(victim_partition), tape)
    }

    /// [`Self::new`] for a victim whose partitions are each of `prefixes` and every partition
    /// named `{prefix}-...` after one of them: prefix `validator-1` matches `validator-1` and
    /// `validator-1-blocks`, never `validator-10`.
    pub fn new_prefixes(prefixes: Vec<String>, tape: &[u8]) -> Self {
        Self::with_victim(VictimPartitions::Prefixes(prefixes), tape)
    }

    fn with_victim(victim: VictimPartitions, tape: &[u8]) -> Self {
        static IDS: AtomicUsize = AtomicUsize::new(0);
        Self {
            id: IDS.fetch_add(1, Ordering::Relaxed),
            victim,
            armed: AtomicBool::new(false),
            ops: AtomicU8::new(0),
            rate: AtomicU8::new(0),
            rng: Mutex::new(FuzzRng::new(
                tape.iter().map(|byte| byte ^ STORAGE_IO_TAG).collect(),
            )),
            once: AtomicBool::new(false),
            swallow: AtomicBool::new(false),
            swallow_next: AtomicBool::new(false),
            injected: AtomicUsize::new(0),
            injected_total: AtomicUsize::new(0),
            failed_ops: AtomicU8::new(0),
            accepted_panics: AtomicUsize::new(0),
            carried_panics: AtomicUsize::new(0),
            observed: AtomicUsize::new(0),
            accept_victim_panics: AtomicBool::new(false),
            accept_after_delivery: AtomicBool::new(false),
            accept_carried: AtomicBool::new(false),
            carried: Mutex::new(Vec::new()),
            corruption_errors: Mutex::new(&[]),
            corruption_stops: Mutex::new(&[]),
            opened: Mutex::new(BTreeSet::new()),
            exempt: Mutex::new(Vec::new()),
        }
    }

    /// Never fails an operation of `ops` on a victim partition whose name contains `fragment`;
    /// such an operation draws nothing.
    pub fn exempt(&self, ops: Ops, fragment: &str) {
        self.exempt.lock().push((ops, fragment.to_string()));
    }

    /// Whether [`Self::exempt`] exempts `op` on `partition`.
    fn is_exempt(&self, partition: &str, op: Ops) -> bool {
        self.exempt
            .lock()
            .iter()
            .any(|(ops, fragment)| ops.contains(op) && partition.contains(fragment.as_str()))
    }

    /// Every partition of the victim's in which a [`StorageFaultContext`] with this controller
    /// opened a blob, in order: the partitions a flip of the victim's storage draws from
    /// ([`flip_closed_blob_in`]).
    pub fn opened_partitions(&self) -> Vec<String> {
        self.opened.lock().iter().cloned().collect()
    }

    /// Whether `partition` is one of the victim's.
    pub fn matches_partition(&self, partition: &str) -> bool {
        match &self.victim {
            VictimPartitions::Exact(victim) => partition == victim,
            VictimPartitions::Prefixes(prefixes) => prefixes.iter().any(|prefix| {
                partition
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
            }),
        }
    }

    /// Fails each of the victim's operations in `ops` at `rate` percent from now on.
    pub fn arm(&self, ops: Ops, rate: u8) {
        self.once.store(false, Ordering::Relaxed);
        self.arm_ops(ops, rate);
    }

    /// Fails the first of the victim's operations in `ops` that its draw at `rate` percent hits,
    /// then disarms: a victim that swallows or retries that failure meets no other.
    pub fn arm_once(&self, ops: Ops, rate: u8) {
        self.once.store(true, Ordering::Relaxed);
        self.arm_ops(ops, rate);
    }

    fn arm_ops(&self, ops: Ops, rate: u8) {
        self.ops.store(ops.0, Ordering::Relaxed);
        self.rate.store(rate, Ordering::Relaxed);
        // Release pairs with the Acquire of `is_armed`, so an armed reader sees `ops` and `rate`.
        self.armed.store(true, Ordering::Release);
    }

    /// Fails no operation from now on.
    pub fn disarm(&self) {
        self.armed.store(false, Ordering::Relaxed);
    }

    /// While `swallow` is set, a failure the controller draws is counted as
    /// injected and the operation goes on as if it had not failed: a planted
    /// control of the checks that an injected failure stops the victim.
    pub fn set_swallow(&self, swallow: bool) {
        self.swallow.store(swallow, Ordering::Relaxed);
    }

    /// Swallows the next failure the controller draws, as [`Self::set_swallow`] does, and no
    /// other: a planted control of the one-shot arming of [`Self::arm_once`].
    pub fn swallow_next(&self) {
        self.swallow_next.store(true, Ordering::Relaxed);
    }

    /// While `accept` is set, the [`scope`] hook also lets unwind the panic of a victim task
    /// whose poll received no injected failure when its message holds one of the errors of
    /// [`Self::set_corruption_errors`] or is one of the stops of [`Self::set_corruption_stops`]:
    /// a victim restarted on storage that a flip corrupted stops where it reads the corruption,
    /// which the controller did not inject. A victim panic with another message, and a panic
    /// outside a victim task, stay stray.
    pub fn set_accept_victim_panics(&self, accept: bool) {
        self.accept_victim_panics.store(accept, Ordering::Relaxed);
    }

    /// While `accept` is set, the [`scope`] hook also lets unwind, until
    /// [`Self::begin_incarnation`], the panic of a victim task whose message carries the exact
    /// error of a failure that was not swallowed and reached the victim in its current
    /// incarnation: a stack that caches a failed sync, or that hands a fatal error to another
    /// task, stops in a later poll or another task than the one that received the failure, on
    /// the same error. A victim panic with another message, a panic outside a victim task, and a
    /// victim panic before any delivery or after a swallowed failure only, stay stray. Off by
    /// default.
    pub fn set_accept_after_delivery(&self, accept: bool) {
        self.accept_after_delivery.store(accept, Ordering::Relaxed);
    }

    /// Gives the [`scope`] hook the errors that a victim's stack reports when it reads storage
    /// that a flip corrupted, for [`Self::set_accept_victim_panics`]. Each entry is an exact
    /// fragment of how the stack renders one error, and a panic message holds the error when it
    /// contains the fragment. Empty by default.
    ///
    /// # Panics
    ///
    /// Panics on an empty entry, which every message contains.
    pub fn set_corruption_errors(&self, errors: &'static [&'static str]) {
        assert!(
            errors.iter().all(|error| !error.is_empty()),
            "storage_io: an empty corruption error holds every panic"
        );
        *self.corruption_errors.lock() = errors;
    }

    /// Gives the [`scope`] hook, for [`Self::set_accept_victim_panics`], the whole panic messages
    /// of the stops of a victim's stack on storage that a flip corrupted whose site drops the
    /// storage error: a panic message is such a stop only when it equals one entry, so a longer
    /// message that starts with the same text needs a corruption error of
    /// [`Self::set_corruption_errors`]. Empty by default.
    ///
    /// # Panics
    ///
    /// Panics on an empty entry.
    pub fn set_corruption_stops(&self, stops: &'static [&'static str]) {
        assert!(
            stops.iter().all(|stop| !stop.is_empty()),
            "storage_io: an empty corruption stop holds no error"
        );
        *self.corruption_stops.lock() = stops;
    }

    /// Whether `message` holds one of the errors of [`Self::set_corruption_errors`] or is one of
    /// the stops of [`Self::set_corruption_stops`].
    fn holds_corruption(&self, message: &str) -> bool {
        self.corruption_errors
            .lock()
            .iter()
            .any(|error| message.contains(error))
            || self.corruption_stops.lock().contains(&message)
    }

    /// Whether the panic with `message` of a victim task whose poll received no injected
    /// failure is a stop the hook lets unwind: under [`Self::set_accept_victim_panics`] when the
    /// message holds one of the errors of [`Self::set_corruption_errors`] or is one of the stops
    /// of [`Self::set_corruption_stops`], and under [`Self::set_accept_after_delivery`] when it
    /// carries the exact error of a failure delivered in this incarnation.
    fn accepts_later_stop(&self, message: Option<&str>) -> bool {
        message.is_some_and(|message| {
            (self.accept_victim_panics.load(Ordering::Relaxed) && self.holds_corruption(message))
                || (self.accept_after_delivery.load(Ordering::Relaxed)
                    && self.carries_delivered(message))
        })
    }

    /// While `accept` is set, the [`scope`] hook also lets unwind, until
    /// [`Self::begin_incarnation`], the panic of any task whose message carries the exact error
    /// of a failure delivered to the victim in its current incarnation: that error names a
    /// victim partition, so only a part of the victim that awaits its storage outside a victim
    /// task can carry it. An error that names a longer partition does not match, and a
    /// swallowed failure delivers no error. Such a panic outside a victim task counts in
    /// [`Self::carried_panics`], not in [`Self::accepted_panics`]. Off by default.
    pub fn set_accept_carried_failures(&self, accept: bool) {
        self.accept_carried.store(accept, Ordering::Relaxed);
    }

    /// Whether `message` carries the exact error of a failure delivered in this incarnation,
    /// not followed by more of a partition name.
    fn carries_delivered(&self, message: &str) -> bool {
        let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        self.carried.lock().iter().any(|error| {
            message
                .match_indices(error.as_str())
                .any(|(at, _)| !message[at + error.len()..].starts_with(is_name))
        })
    }

    /// Whether operations can fail now.
    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    /// The failures injected into the victim's current incarnation: since the controller was
    /// made or last began an incarnation ([`Self::begin_incarnation`]). A swallowed failure
    /// counts too.
    pub fn injected(&self) -> usize {
        self.injected.load(Ordering::Relaxed)
    }

    /// The failures injected over the whole run.
    pub fn injected_total(&self) -> usize {
        self.injected_total.load(Ordering::Relaxed)
    }

    /// The operations that failed in the victim's current incarnation.
    pub fn failed_ops(&self) -> Ops {
        Ops(self.failed_ops.load(Ordering::Relaxed))
    }

    /// The panics of victim tasks the [`scope`] hook let unwind into the runtime in the victim's
    /// current incarnation.
    pub fn accepted_panics(&self) -> usize {
        self.accepted_panics.load(Ordering::Relaxed)
    }

    /// The failures of the victim's current incarnation that reached an operation: delivered
    /// errors and swallowed draws. A failed [`Blob::start_sync`] draws when it starts but reaches
    /// its caller only when its handle is awaited, so a handle dropped unawaited counts in
    /// [`Self::injected`] and not here.
    pub fn observed(&self) -> usize {
        self.observed.load(Ordering::Relaxed)
    }

    /// The panics outside victim tasks the [`scope`] hook let unwind in the victim's current
    /// incarnation because they carry a delivered failure
    /// ([`Self::set_accept_carried_failures`]); [`Self::accepted_panics`] does not count them.
    pub fn carried_panics(&self) -> usize {
        self.carried_panics.load(Ordering::Relaxed)
    }

    /// Forgets what the victim's previous incarnation received: its injected and observed
    /// failures, the errors delivered, the operations they failed, and its accepted and carried
    /// panics. A driver calls it whenever the victim's engine is crashed or about to be built
    /// again, so no failure of one incarnation excuses a return of the next.
    pub fn begin_incarnation(&self) {
        self.injected.store(0, Ordering::Relaxed);
        self.carried.lock().clear();
        self.failed_ops.store(0, Ordering::Relaxed);
        self.accepted_panics.store(0, Ordering::Relaxed);
        self.carried_panics.store(0, Ordering::Relaxed);
        self.observed.store(0, Ordering::Relaxed);
    }

    /// A draw below `bound` from the controller's stream; zero for a zero bound.
    pub fn draw(&self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        self.rng.lock().random_range(0..bound)
    }

    /// The failure of `op` on `partition`, delivered to the poll running now (see
    /// [`Self::deliver`]).
    fn inject(&self, partition: &str, op: Ops) -> Result<(), Error> {
        match self.draw_failure(partition, op) {
            Some(error) => Err(self.deliver(error)),
            None => Ok(()),
        }
    }

    /// The failure of `op` on `partition`, when the controller is armed for it and its draw at
    /// the armed rate hits; counted, and `None` when it is swallowed. Draws only for an armed
    /// operation on one of the victim's partitions.
    fn draw_failure(&self, partition: &str, op: Ops) -> Option<Error> {
        if !self.is_armed()
            || !self.matches_partition(partition)
            || !Ops(self.ops.load(Ordering::Relaxed)).contains(op)
            || self.is_exempt(partition, op)
        {
            return None;
        }
        let rate = u64::from(self.rate.load(Ordering::Relaxed));
        if self.draw(100) >= rate {
            return None;
        }
        // A one-shot plan takes its shot by disarming; a concurrent draw that hit too finds it
        // taken.
        if self.once.load(Ordering::Relaxed) && !self.armed.swap(false, Ordering::AcqRel) {
            return None;
        }
        self.injected.fetch_add(1, Ordering::Relaxed);
        self.injected_total.fetch_add(1, Ordering::Relaxed);
        self.failed_ops.fetch_or(op.0, Ordering::Relaxed);
        if self.swallow.load(Ordering::Relaxed) || self.swallow_next.swap(false, Ordering::Relaxed)
        {
            self.observed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(Error::Io(Arc::new(io::Error::other(format!(
            "storage_io: injected {op} failure on {partition}"
        )))))
    }

    /// Delivers `error` to the victim poll running on this thread, if any, so the hook accepts
    /// a panic before that poll ends against this controller, records its error for
    /// [`Self::set_accept_after_delivery`] and [`Self::set_accept_carried_failures`], and returns
    /// it.
    fn deliver(&self, error: Error) -> Error {
        self.observed.fetch_add(1, Ordering::Relaxed);
        if let Error::Io(io) = &error {
            self.carried.lock().push(io.to_string());
        }
        VICTIM_POLL.with(|poll| {
            if let Some(mark) = poll.get() {
                poll.set(Some(PollMark {
                    received: Some(self.id),
                    ..mark
                }));
            }
        });
        error
    }
}

/// The storage stack of an engine whose storage partition is `partition`, over `inner`:
/// [`StorageFaultContext`], with the controller of the [`scope`] in force when `partition` is its
/// victim's, over [`StorageLatencyContext`] with the controller of the storage-latency scope in
/// force ([`crate::storage_latency::current`]), over [`YieldingSyncContext`] with the suspension
/// turns in force ([`crate::yielding_sync::turns`]), over [`TornShadowContext`] with the tear
/// scope's shadow ([`crate::single_node_tear::current`]). See the module documentation.
pub fn engine_storage<E>(
    inner: E,
    partition: &str,
) -> StorageFaultContext<StorageLatencyContext<YieldingSyncContext<TornShadowContext<E>>>> {
    StorageFaultContext::new(
        StorageLatencyContext::new(
            YieldingSyncContext::new(
                TornShadowContext::new(inner, crate::single_node_tear::current()),
                crate::yielding_sync::turns(),
            ),
            crate::storage_latency::current(),
        ),
        victim(partition),
    )
}

/// The storage stack of a part of a node whose storage partitions are `partition` or start
/// with `{partition}-`, over `inner`: [`StorageFaultContext`], with the controller of the
/// [`scope`] in force when `partition` is one of its victim's, over [`StorageLatencyContext`]
/// with the controller of the storage-latency scope in force
/// ([`crate::storage_latency::current`]), over [`YieldingSyncContext`] with the suspension turns
/// in force ([`crate::yielding_sync::turns`]). Without a matching controller and outside a
/// storage-latency scope every call forwards.
pub fn wrap_context<E>(
    inner: E,
    partition: &str,
) -> StorageFaultContext<StorageLatencyContext<YieldingSyncContext<E>>> {
    StorageFaultContext::new(
        StorageLatencyContext::new(
            YieldingSyncContext::new(inner, crate::yielding_sync::turns()),
            crate::storage_latency::current(),
        ),
        victim(partition),
    )
}

thread_local! {
    static CURRENT: RefCell<Vec<Arc<StorageFaultController>>> = const { RefCell::new(Vec::new()) };
    static VICTIM_POLL: Cell<Option<PollMark>> = const { Cell::new(None) };
    static STRAY: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// The controllers of the [`scope`] or [`scope_many`] in force on this thread, in order.
pub fn controllers() -> Vec<Arc<StorageFaultController>> {
    CURRENT.with(|current| current.borrow().clone())
}

/// The first controller of the scope in force on this thread whose victim `partition` belongs
/// to ([`StorageFaultController::matches_partition`]).
pub fn victim(partition: &str) -> Option<Arc<StorageFaultController>> {
    CURRENT.with(|current| {
        current
            .borrow()
            .iter()
            .find(|controller| controller.matches_partition(partition))
            .cloned()
    })
}

/// The first panic since the scope began that the hook did not let unwind, with its message;
/// taking it clears it.
pub fn take_stray_panic() -> Option<String> {
    STRAY.with(|stray| stray.borrow_mut().take())
}

/// [`scope_many`] with one controller.
#[must_use = "the controller is in force until the guard drops"]
pub fn scope(controller: Arc<StorageFaultController>) -> Scope {
    scope_many(vec![controller])
}

/// Puts `controllers` in force on this thread until the returned guard drops, and installs the
/// panic hook of the module documentation if this process has none yet. Each controller judges
/// the panics of its own victim: the hook counts a panic against the controller whose failure
/// the panicking poll received, or else the one whose victim task panicked. The guard restores
/// the controllers in force before, also when the thread unwinds.
#[must_use = "the controllers are in force until the guard drops"]
pub fn scope_many(controllers: Vec<Arc<StorageFaultController>>) -> Scope {
    install_hook();
    STRAY.with(|stray| stray.borrow_mut().take());
    let previous =
        CURRENT.with(|current| std::mem::replace(&mut *current.borrow_mut(), controllers));
    Scope { previous }
}

/// Guard of [`scope`] and [`scope_many`]: restores the previous controllers on drop.
pub struct Scope {
    previous: Vec<Arc<StorageFaultController>>,
}

impl Drop for Scope {
    fn drop(&mut self) {
        let previous = std::mem::take(&mut self.previous);
        CURRENT.with(|current| *current.borrow_mut() = previous);
    }
}

/// Installs, once per process, the hook in front of the one in force (see the module
/// documentation).
fn install_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let controllers = CURRENT
                .try_with(|current| current.try_borrow().map(|c| c.clone()).unwrap_or_default())
                .unwrap_or_default();
            if controllers.is_empty() {
                return previous(info);
            }
            let message = panic_message(info);
            let mark = VICTIM_POLL.try_with(Cell::get).ok().flatten();
            match judge_panic(&controllers, mark, message) {
                Some((controller, Accepted::Victim)) => {
                    controller.accepted_panics.fetch_add(1, Ordering::Relaxed);
                    log_accepted("victim stopped on an injected failure", info);
                }
                Some((controller, Accepted::Carried)) => {
                    controller.carried_panics.fetch_add(1, Ordering::Relaxed);
                    log_accepted("a delivered failure stopped a task", info);
                }
                None => {
                    let _ = STRAY.try_with(|stray| {
                        if let Ok(mut stray) = stray.try_borrow_mut() {
                            stray.get_or_insert_with(|| info.to_string());
                        }
                    });
                    previous(info);
                }
            }
        }));
    });
}

/// How the hook let a panic unwind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Accepted {
    /// In a victim poll ([`StorageFaultController::accepted_panics`]).
    Victim,
    /// Outside one, carrying a delivered failure
    /// ([`StorageFaultController::carried_panics`]).
    Carried,
}

/// The controller of `controllers` that lets a panic with `message` unwind, and how, or `None`
/// for a stray panic. In a victim poll (`mark`), the controller whose injected failure the poll
/// received accepts it. Without one, the poll's own controller judges a later stop
/// ([`StorageFaultController::accepts_later_stop`]); a poll that no victim context spawned
/// ([`victim_poll`]) asks every controller. Otherwise the first controller that accepts carried
/// failures and whose delivered failure the message carries accepts it as carried.
fn judge_panic<'a>(
    controllers: &'a [Arc<StorageFaultController>],
    mark: Option<PollMark>,
    message: Option<&str>,
) -> Option<(&'a Arc<StorageFaultController>, Accepted)> {
    let by_id = |id: usize| controllers.iter().find(|controller| controller.id == id);
    let victim = mark.and_then(|mark| match mark.received.and_then(by_id) {
        Some(controller) => Some(controller),
        None => match mark.owner {
            Some(owner) => by_id(owner).filter(|controller| controller.accepts_later_stop(message)),
            None => controllers
                .iter()
                .find(|controller| controller.accepts_later_stop(message)),
        },
    });
    if let Some(controller) = victim {
        return Some((controller, Accepted::Victim));
    }
    let message = message?;
    controllers
        .iter()
        .find(|controller| {
            controller.accept_carried.load(Ordering::Relaxed)
                && controller.carries_delivered(message)
        })
        .map(|controller| (controller, Accepted::Carried))
}

/// Writes an accepted panic to standard error when the fuzz log is on.
fn log_accepted(what: &str, info: &panic::PanicHookInfo<'_>) {
    if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
        eprintln!("storage_io: {what}: {info}");
    }
}

/// The message of the panic `info` describes, when it has one.
fn panic_message<'a>(info: &'a panic::PanicHookInfo<'_>) -> Option<&'a str> {
    let payload = info.payload();
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
}

/// The victim poll running on this thread: the controller of the victim context that spawned
/// its task, if one did, and the controller whose injected failure it received, if any.
#[derive(Clone, Copy, Debug)]
struct PollMark {
    owner: Option<usize>,
    received: Option<usize>,
}

/// Marks this thread as running a victim poll of `owner` that has received no injected failure
/// yet, until dropped; restores the previous mark, also when the poll unwinds.
struct VictimPoll {
    previous: Option<PollMark>,
}

impl VictimPoll {
    fn enter(owner: Option<usize>) -> Self {
        let mark = PollMark {
            owner,
            received: None,
        };
        Self {
            previous: VICTIM_POLL.with(|poll| poll.replace(Some(mark))),
        }
    }
}

impl Drop for VictimPoll {
    fn drop(&mut self) {
        VICTIM_POLL.with(|poll| poll.set(self.previous));
    }
}

/// A task spawned through a victim's [`StorageFaultContext`], of the controller `owner`: each
/// poll runs under [`VictimPoll`].
struct VictimTask<F> {
    inner: Pin<Box<F>>,
    owner: Option<usize>,
}

/// `future` with each of its polls run as the poll of a victim task: the [`scope`] hook lets a
/// panic unwind in its polls as it does in a task the victim's [`StorageFaultContext`] spawned,
/// in a poll that received an injected failure with any message, and in another poll when the
/// message carries a delivered failure's exact error
/// ([`StorageFaultController::set_accept_after_delivery`]), or holds one of the errors of
/// [`StorageFaultController::set_corruption_errors`] or is one of the stops of
/// [`StorageFaultController::set_corruption_stops`]
/// ([`StorageFaultController::set_accept_victim_panics`]), for any controller in force. Await
/// the part of a victim's start that runs in the caller's task under it, inside
/// [`std::panic::catch_unwind`] or an equivalent, to treat the victim stopping there as a stop
/// and not as a stray panic.
pub fn victim_poll<F: Future>(future: F) -> impl Future<Output = F::Output> {
    VictimTask {
        inner: Box::pin(future),
        owner: None,
    }
}

impl<F: Future> Future for VictimTask<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let _poll = VictimPoll::enter(self.owner);
        self.inner.as_mut().poll(cx)
    }
}

/// Context wrapper of a victim's storage: with a controller, its armed operations on the victim's
/// partitions fail before they reach the wrapped storage, and the tasks it spawns are victim
/// tasks (see the module documentation). Without one every call forwards.
pub struct StorageFaultContext<E> {
    inner: E,
    controller: Option<Arc<StorageFaultController>>,
}

impl<E> StorageFaultContext<E> {
    /// Wraps `inner`; give `controller` only to the victim's storage.
    pub const fn new(inner: E, controller: Option<Arc<StorageFaultController>>) -> Self {
        Self { inner, controller }
    }

    fn fault(&self, partition: &str, op: Ops) -> Result<(), Error> {
        match &self.controller {
            Some(controller) => controller.inject(partition, op),
            None => Ok(()),
        }
    }
}

impl<E: Supervisor> Supervisor for StorageFaultContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
            controller: self.controller.clone(),
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            controller: self.controller,
        }
    }
}

impl<E: Clock> Clock for StorageFaultContext<E> {
    fn current(&self) -> SystemTime {
        self.inner.current()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static + use<E> {
        self.inner.sleep(duration)
    }

    fn sleep_until(
        &self,
        deadline: SystemTime,
    ) -> impl Future<Output = ()> + Send + 'static + use<E> {
        self.inner.sleep_until(deadline)
    }
}

impl<E: Metrics> Metrics for StorageFaultContext<E> {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(
        &self,
        name: N,
        help: H,
        metric: M,
    ) -> Registered<M> {
        self.inner.register(name, help, metric)
    }

    fn encode(&self) -> String {
        self.inner.encode()
    }
}

impl<E: TryRng> TryRng for StorageFaultContext<E> {
    type Error = E::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.inner.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.inner.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.try_fill_bytes(dest)
    }
}

impl<E: TryCryptoRng> TryCryptoRng for StorageFaultContext<E> {}

impl<E: Spawner> Spawner for StorageFaultContext<E> {
    fn shared(mut self, blocking: bool) -> Self {
        self.inner = self.inner.shared(blocking);
        self
    }

    fn dedicated(mut self) -> Self {
        self.inner = self.inner.dedicated();
        self
    }

    fn spawn<F, Fut, T>(self, f: F) -> Handle<T>
    where
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let Some(controller) = self.controller else {
            return self.inner.spawn(move |inner| {
                f(Self {
                    inner,
                    controller: None,
                })
            });
        };
        let owner = Some(controller.id);
        self.inner.spawn(move |inner| VictimTask {
            inner: Box::pin(f(Self {
                inner,
                controller: Some(controller),
            })),
            owner,
        })
    }

    async fn stop(self, value: i32, timeout: Option<Duration>) -> Result<(), Error> {
        self.inner.stop(value, timeout).await
    }

    fn stopped(&self) -> Signal {
        self.inner.stopped()
    }
}

impl<E: Storage> Storage for StorageFaultContext<E> {
    type Blob = StorageFaultBlob<E::Blob>;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        self.fault(partition, Ops::OPEN)?;
        let (inner, len, version) =
            boxed(self.inner.open_versioned(partition, name, versions)).await?;
        let controller = self
            .controller
            .clone()
            .filter(|controller| controller.matches_partition(partition))
            .map(|controller| {
                controller.opened.lock().insert(partition.to_string());
                (controller, partition.to_string())
            });
        Ok((StorageFaultBlob { inner, controller }, len, version))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.fault(partition, Ops::REMOVE)?;
        boxed(self.inner.remove(partition, name)).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.fault(partition, Ops::SCAN)?;
        boxed(self.inner.scan(partition)).await
    }
}

/// `future` behind a pointer, so a wrapper's call adds nothing to the depth of the layout of the
/// futures that await it: the deepest stacks reach the compiler's limit without it.
fn boxed<'a, T>(
    future: impl Future<Output = T> + Send + 'a,
) -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
    Box::pin(future)
}

/// Blob of a [`StorageFaultContext`]: on a victim's partition its armed operations fail before
/// they reach the wrapped blob, so a failed write writes nothing and a failed sync syncs nothing.
pub struct StorageFaultBlob<B> {
    inner: B,
    /// The controller, with the blob's partition, when that partition is one of its victim's.
    controller: Option<(Arc<StorageFaultController>, String)>,
}

impl<B> StorageFaultBlob<B> {
    fn fault(&self, op: Ops) -> Result<(), Error> {
        match &self.controller {
            Some((controller, partition)) => controller.inject(partition, op),
            None => Ok(()),
        }
    }
}

// A started sync draws its failure when it starts and delivers it when its handle is awaited; a
// started read draws and delivers when its handle is awaited, after the wrapped storage's read
// completed (in this stack it may complete before the handle exists), so an abandoned read
// injects nothing and a read the storage failed keeps its error. Either way the poll that
// receives the error is the one that acts on it.

impl<B: Blob> Blob for StorageFaultBlob<B> {
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.fault(Ops::READ)?;
        boxed(self.inner.read_at_buf(offset, len, bufs, options)).await
    }

    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.fault(Ops::READ)?;
        boxed(self.inner.read_at(offset, len, options)).await
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        // An empty write changes nothing and is no durability barrier, so it cannot fail.
        let bufs = bufs.into();
        if !bufs.is_empty() {
            self.fault(Ops::WRITE)?;
            // A synced write is also a sync: the storage persists a clean section's pages this
            // way without calling `sync`.
            if options.contains(WriteOptions::SYNC) {
                self.fault(Ops::SYNC)?;
            }
        }
        boxed(self.inner.write_at(offset, bufs, options)).await
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        self.fault(Ops::RESIZE)?;
        boxed(self.inner.resize(len)).await
    }

    async fn sync(&self) -> Result<(), Error> {
        self.fault(Ops::SYNC)?;
        boxed(self.inner.sync()).await
    }

    async fn start_sync(&self) -> Handle<()> {
        if let Some((controller, partition)) = &self.controller
            && let Some(error) = controller.draw_failure(partition, Ops::SYNC)
        {
            let controller = controller.clone();
            return Handle::from_future(async move { Err(controller.deliver(error)) });
        }
        boxed(self.inner.start_sync()).await
    }

    async fn start_read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> Handle<Vec<IoBufsMut>> {
        let reads = boxed(self.inner.start_read_many(ranges, options)).await;
        let Some((controller, partition)) = self.controller.clone() else {
            return reads;
        };
        // The wrapped storage may have read already: its error keeps its cause, and only a
        // non-empty read it completed can fail as injected.
        let empty = ranges.is_empty();
        Handle::from_future(async move {
            let bufs = reads.await?;
            if !empty && let Some(error) = controller.draw_failure(&partition, Ops::READ) {
                return Err(controller.deliver(error));
            }
            Ok(bufs)
        })
    }
}

/// Where [`flip_closed_blob`] or [`flip_closed_blob_in`] flipped a bit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flip {
    /// The blob's name.
    pub name: Vec<u8>,
    /// The offset of the flipped byte in the blob.
    pub offset: u64,
    /// The bit toggled in that byte.
    pub mask: u8,
}

impl Flip {
    /// The section of a segmented journal whose blob the flip changed: the blob's name read as a
    /// big-endian `u64`, or `None` for a name of another length.
    pub fn journal_section(&self) -> Option<u64> {
        <[u8; 8]>::try_from(self.name.as_slice())
            .ok()
            .map(u64::from_be_bytes)
    }
}

/// Toggles bit `bit % 8` of one byte in a non-final physical page of one blob of `partition`
/// that holds at least two physical pages, and syncs it. The blob, the page and the byte are
/// drawn from `controller`'s stream. Returns `None`, changing nothing, when no blob of the
/// partition has two pages.
///
/// Call it on the raw runtime context after every task that owned these blobs was aborted and
/// its handle awaited. A blob such a task still holds is opened again after one executor turn,
/// at most [`JOURNAL_RELEASE_PASSES`] times.
///
/// # Panics
///
/// Panics when a blob is still open after that, or when the runtime fails a scan, an open, a
/// read, a write or a sync.
pub async fn flip_closed_blob(
    context: &deterministic::Context,
    partition: &str,
    controller: &StorageFaultController,
    bit: u8,
) -> Option<Flip> {
    flip_closed_blob_in(context, &[partition.to_string()], controller, bit)
        .await
        .map(|(_, flip)| flip)
}

/// [`flip_closed_blob`] over every blob of `partitions`, in their order: the blob is drawn from
/// the blobs of all of them that hold at least two physical pages. Returns the flipped blob's
/// partition with the flip; `None`, changing nothing, when no blob of any of them has two pages.
/// A partition that does not exist holds no blob.
///
/// # Panics
///
/// As [`flip_closed_blob`].
pub async fn flip_closed_blob_in(
    context: &deterministic::Context,
    partitions: &[String],
    controller: &StorageFaultController,
    bit: u8,
) -> Option<(String, Flip)> {
    let mut candidates = Vec::new();
    for partition in partitions {
        let names = match context.scan(partition).await {
            Ok(names) => names,
            Err(Error::PartitionMissing(_)) => continue,
            Err(error) => panic!("storage_io: unable to scan {partition}: {error}"),
        };
        for name in names {
            let (blob, len) = open_released(context, partition, &name).await;
            drop(blob);
            if len > PHYSICAL_PAGE_SIZE {
                candidates.push((partition, name, len));
            }
        }
    }
    let count = u64::try_from(candidates.len()).expect("blob count fits in u64");
    if count == 0 {
        return None;
    }
    let index = usize::try_from(controller.draw(count)).expect("index fits in usize");
    let (partition, name, len) = candidates.swap_remove(index);
    let final_page = (len - 1) / PHYSICAL_PAGE_SIZE;
    let page = controller.draw(final_page);
    let offset = page * PHYSICAL_PAGE_SIZE + controller.draw(PHYSICAL_PAGE_SIZE);
    let mask = 1u8 << (bit % 8);
    let (blob, _) = open_released(context, partition, &name).await;
    let read = blob
        .read_at(offset, 1, ReadOptions::DONT_CACHE)
        .await
        .unwrap_or_else(|error| panic!("storage_io: unable to read {partition}: {error}"))
        .coalesce();
    let byte = read.as_ref()[0] ^ mask;
    blob.write_at(offset, vec![byte], WriteOptions::default())
        .await
        .unwrap_or_else(|error| panic!("storage_io: unable to write {partition}: {error}"));
    blob.sync()
        .await
        .unwrap_or_else(|error| panic!("storage_io: unable to sync {partition}: {error}"));
    Some((partition.clone(), Flip { name, offset, mask }))
}

/// Opens blob `name` of `partition`, waiting one executor turn at a time, at most
/// [`JOURNAL_RELEASE_PASSES`] times, while an aborted task still holds it.
async fn open_released(
    context: &deterministic::Context,
    partition: &str,
    name: &[u8],
) -> (<deterministic::Context as Storage>::Blob, u64) {
    let mut passes = 0;
    loop {
        match context
            .open_versioned(
                partition,
                name,
                BlobVersion::new(0)..=BlobVersion::new(u16::MAX),
            )
            .await
        {
            Ok((blob, len, _)) => return (blob, len),
            Err(Error::BlobAlreadyOpen(..)) => {
                assert!(
                    passes < JOURNAL_RELEASE_PASSES,
                    "storage_io: blob {name:02x?} of partition {partition} still open after \
                     {passes} executor passes: it has an owner that no abort reached",
                );
                passes += 1;
                reschedule().await;
            }
            Err(error) => {
                panic!("storage_io: unable to open blob {name:02x?} of {partition}: {error}")
            }
        }
    }
}

/// Which truncation of the flipped section [`judge_journal_replay`] accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalFlipPolicy {
    /// The flipped section may replay any prefix of the records it held.
    AllowFlippedPrefix,
    /// The flipped section may replay a shorter prefix of the records it held only when no later
    /// section held a record: recovery may truncate only the journal's tail, and damage to an
    /// earlier section must fail the replay.
    RejectNonTailTruncation,
    /// The flipped section must replay every record it held, whether a later section held a
    /// record or not: a flip lands in a closed blob, whose records are synced, so recovery may
    /// truncate none of them, and damage to any section must fail the replay.
    RejectSyncedTruncation,
}

/// The policy of the live voter-journal flip checks of the Simplex and Marshal drivers. The
/// journal's recovery truncates a section at a page whose checksum fails, also in a synced
/// section before the tail, so the live checks accept any prefix of the flipped section.
pub const VOTER_JOURNAL_FLIP_POLICY: JournalFlipPolicy = JournalFlipPolicy::AllowFlippedPrefix;

/// A replay of a flipped journal that [`judge_journal_replay`] accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalReplay {
    /// Whether no section after the flipped one held a record before the flip.
    pub tail: bool,
    /// The count of records the journal held before the flip.
    pub held: usize,
    /// The count of records the replay returned, or the error that stopped it.
    pub kept: Result<usize, String>,
}

impl fmt::Display for JournalReplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kept {
            Ok(kept) => write!(f, "kept({kept}/{})", self.held)?,
            Err(error) => write!(f, "rejected({error})")?,
        }
        write!(f, " tail={}", self.tail)
    }
}

/// A replay of a flipped journal that [`judge_journal_replay`] rejects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalFlipDivergence {
    /// The record at `section` and `offset` replays after the record at `previous`, which does
    /// not come before it.
    OutOfOrder {
        section: u64,
        offset: u64,
        previous: (u64, u64),
    },
    /// Section `section` replays records, and it held none.
    UnheldSection { section: u64 },
    /// Section `section`, which the flip did not change, replays `replayed` records that are not
    /// the `held` records it held.
    ChangedSection {
        section: u64,
        replayed: usize,
        held: usize,
    },
    /// The flipped section `section` replays `replayed` records that are not a prefix of the
    /// `held` records it held.
    NotAPrefix {
        section: u64,
        replayed: usize,
        held: usize,
    },
    /// The flipped section `section`, which a later section follows, replays `kept` of the `had`
    /// records it held.
    TruncatedNonTail {
        section: u64,
        kept: usize,
        had: usize,
    },
    /// The flipped section `section`, a closed section whose records are synced, replays `kept`
    /// of the `had` records it held.
    TruncatedSynced {
        section: u64,
        kept: usize,
        had: usize,
    },
}

impl fmt::Display for JournalFlipDivergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfOrder {
                section,
                offset,
                previous: (previous_section, previous_offset),
            } => write!(
                f,
                "the record at section {section} offset {offset} replays after section \
                 {previous_section} offset {previous_offset}"
            ),
            Self::UnheldSection { section } => write!(f, "section {section} was not held"),
            Self::ChangedSection {
                section,
                replayed,
                held,
            } => write!(
                f,
                "unflipped section {section} replays {replayed} records that are not the {held} \
                 it held"
            ),
            Self::NotAPrefix {
                section,
                replayed,
                held,
            } => write!(
                f,
                "flipped section {section} replays {replayed} records that are not a prefix of \
                 the {held} it held"
            ),
            Self::TruncatedNonTail { section, kept, had } => write!(
                f,
                "flipped section {section}, which a later section follows, replays {kept} of \
                 the {had} records it held"
            ),
            Self::TruncatedSynced { section, kept, had } => write!(
                f,
                "flipped closed section {section} replays {kept} of the {had} synced records it \
                 held"
            ),
        }
    }
}

/// Judges `replay`, the replay of a segmented journal after a flip changed its section
/// `flipped`, against `held`, the records it replayed before the flip. A failed replay passes. A
/// replay that returns records passes only as the journal's recovery may return them: in
/// strictly increasing (section, offset) order, with no section that held no record, every
/// other section exactly as held, and the flipped section a prefix of what it held (empty for a
/// flip in its first page), which `policy` may require to be all of it.
pub fn judge_journal_replay<E: fmt::Display>(
    held: &[JournalRecord],
    flipped: u64,
    replay: Result<Vec<JournalRecord>, E>,
    policy: JournalFlipPolicy,
) -> Result<JournalReplay, JournalFlipDivergence> {
    let tail = held.iter().all(|(section, _, _)| *section <= flipped);
    let after = match replay {
        Ok(after) => after,
        Err(error) => {
            return Ok(JournalReplay {
                tail,
                held: held.len(),
                kept: Err(error.to_string()),
            });
        }
    };
    if let Some(pair) = after
        .windows(2)
        .find(|pair| (pair[0].0, pair[0].1) >= (pair[1].0, pair[1].1))
    {
        return Err(JournalFlipDivergence::OutOfOrder {
            section: pair[1].0,
            offset: pair[1].1,
            previous: (pair[0].0, pair[0].1),
        });
    }
    let (kept, replayed) = (by_section(held), by_section(&after));
    if let Some(&section) = replayed.keys().find(|section| !kept.contains_key(section)) {
        return Err(JournalFlipDivergence::UnheldSection { section });
    }
    for (&section, records) in &kept {
        let again = replayed.get(&section).map_or(&[][..], Vec::as_slice);
        if section != flipped {
            if records.as_slice() != again {
                return Err(JournalFlipDivergence::ChangedSection {
                    section,
                    replayed: again.len(),
                    held: records.len(),
                });
            }
        } else if !records.starts_with(again) {
            return Err(JournalFlipDivergence::NotAPrefix {
                section,
                replayed: again.len(),
                held: records.len(),
            });
        } else if policy == JournalFlipPolicy::RejectSyncedTruncation && again.len() < records.len()
        {
            return Err(JournalFlipDivergence::TruncatedSynced {
                section,
                kept: again.len(),
                had: records.len(),
            });
        } else if policy == JournalFlipPolicy::RejectNonTailTruncation
            && !tail
            && again.len() < records.len()
        {
            return Err(JournalFlipDivergence::TruncatedNonTail {
                section,
                kept: again.len(),
                had: records.len(),
            });
        }
    }
    Ok(JournalReplay {
        tail,
        held: held.len(),
        kept: Ok(after.len()),
    })
}

/// `records` grouped by section, each group in the order of `records`.
fn by_section(records: &[JournalRecord]) -> BTreeMap<u64, Vec<&JournalRecord>> {
    let mut sections: BTreeMap<u64, Vec<&JournalRecord>> = BTreeMap::new();
    for record in records {
        sections.entry(record.0).or_default().push(record);
    }
    sections
}

/// The stored bytes of one journal record, whatever it encodes.
struct RawRecord(Vec<u8>);

impl Write for RawRecord {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.0);
    }
}

impl EncodeSize for RawRecord {
    fn encode_size(&self) -> usize {
        self.0.len()
    }
}

impl Read for RawRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        let mut bytes = vec![0; buf.remaining()];
        buf.copy_to_slice(&mut bytes);
        Ok(Self(bytes))
    }
}

/// Replays the segmented journal in `partition` with the page layout of the voter journals
/// ([`PAGE_SIZE`]), on a child of `context` with the attribute `read = read`, and returns the
/// stored bytes of every record in replay order, or the error that stopped the open or the
/// replay. The replay is the journal's recovery, which truncates a torn tail; it needs no scheme
/// and decodes no record. While the runtime reports one of the journal's blobs as open, it waits
/// one executor pass and opens it again.
///
/// # Panics
///
/// Panics when a blob of the journal is still open after [`JOURNAL_RELEASE_PASSES`] executor
/// passes.
pub async fn read_raw_journal(
    context: &deterministic::Context,
    partition: &str,
    read: u64,
) -> Result<Vec<JournalRecord>, JournalError> {
    let context = context.child("storage_io").with_attribute("read", read);
    let mut passes = 0;
    let mut replay = loop {
        let opened = Journal::<_, RawRecord>::init(
            context.child("journal"),
            JournalConfig {
                partition: partition.to_string(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024 * 1024),
                replay_buffer: NZUsize!(1024 * 1024),
            },
            ReadOptions::DONT_CACHE,
        )
        .await;
        match opened {
            Ok(replay) => break replay,
            Err(JournalError::Runtime(Error::BlobAlreadyOpen(_, blob))) => {
                assert!(
                    passes < JOURNAL_RELEASE_PASSES,
                    "journal still open after {passes} executor passes: blob {blob} of \
                     partition {partition} has an owner that no abort reached",
                );
                passes += 1;
                reschedule().await;
            }
            Err(error) => return Err(error),
        }
    };
    let mut records = Vec::new();
    while let Some(item) = replay.next().await {
        let (section, offset, _, RawRecord(bytes)) = item?;
        records.push((section, offset, bytes));
    }
    Ok(records)
}

/// A read-back of a journal that [`judge_journal_readback`] accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalReadback {
    /// The count of records the ground truth held.
    pub held: usize,
    /// The count of records the read-back returned.
    pub returned: usize,
    /// The count of sections of the ground truth that the read-back no longer returns.
    pub pruned: usize,
}

impl fmt::Display for JournalReadback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "held={} returned={} pruned={}",
            self.held, self.returned, self.pruned
        )
    }
}

/// A read-back of a journal that [`judge_journal_readback`] rejects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalReadbackDivergence {
    /// The record at `section` and `offset` returns after the record at `previous`, which does
    /// not come before it.
    OutOfOrder {
        section: u64,
        offset: u64,
        previous: (u64, u64),
    },
    /// No record returns in section `newest` or above, the highest section the ground truth held
    /// a record in; `returned` is the highest section that returns records, if any.
    LostNewest { newest: u64, returned: Option<u64> },
    /// Section `section` held records and returns none, while the lower section `oldest`
    /// returns records: only the oldest sections may be pruned.
    Hole { section: u64, oldest: u64 },
    /// Section `section` returns `returned` records that do not start with the `held` records
    /// it held.
    Changed {
        section: u64,
        returned: usize,
        held: usize,
    },
}

impl fmt::Display for JournalReadbackDivergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfOrder {
                section,
                offset,
                previous: (previous_section, previous_offset),
            } => write!(
                f,
                "the record at section {section} offset {offset} returns after section \
                 {previous_section} offset {previous_offset}"
            ),
            Self::LostNewest { newest, returned } => write!(
                f,
                "no record returns in section {newest}, the newest the ground truth held, or \
                 above; the newest that returns records is {returned:?}"
            ),
            Self::Hole { section, oldest } => write!(
                f,
                "section {section} held records and returns none above the oldest section \
                 {oldest} that returns records"
            ),
            Self::Changed {
                section,
                returned,
                held,
            } => write!(
                f,
                "section {section} returns {returned} records that do not start with the \
                 {held} it held"
            ),
        }
    }
}

/// Judges `after`, a read of a segmented journal after a later incarnation of its owner ran on
/// it and crashed, against `truth`, the read of the same journal before that incarnation
/// started. The incarnation may append records and prune the oldest sections, and nothing
/// else. `after` passes when its records come in strictly increasing (section, offset) order
/// and, unless `truth` is empty, when it returns records in the newest section `truth` held a
/// record in or above, every section of `truth` that returns no record is below the oldest that
/// returns records, and every section of `truth` that returns records starts with the records
/// it held, each at the same offset with the same bytes.
pub fn judge_journal_readback(
    truth: &[JournalRecord],
    after: &[JournalRecord],
) -> Result<JournalReadback, JournalReadbackDivergence> {
    if let Some(pair) = after
        .windows(2)
        .find(|pair| (pair[0].0, pair[0].1) >= (pair[1].0, pair[1].1))
    {
        return Err(JournalReadbackDivergence::OutOfOrder {
            section: pair[1].0,
            offset: pair[1].1,
            previous: (pair[0].0, pair[0].1),
        });
    }
    let (held, returned) = (by_section(truth), by_section(after));
    let mut pruned = 0;
    if let Some(&newest) = held.keys().next_back() {
        let returned_newest = returned.keys().next_back().copied();
        if returned_newest.is_none_or(|section| section < newest) {
            return Err(JournalReadbackDivergence::LostNewest {
                newest,
                returned: returned_newest,
            });
        }
        let oldest = *returned
            .keys()
            .next()
            .expect("the read-back returns records");
        for (&section, records) in &held {
            let Some(again) = returned.get(&section) else {
                if section > oldest {
                    return Err(JournalReadbackDivergence::Hole { section, oldest });
                }
                pruned += 1;
                continue;
            };
            if !again.starts_with(records) {
                return Err(JournalReadbackDivergence::Changed {
                    section,
                    returned: again.len(),
                    held: records.len(),
                });
            }
        }
    }
    Ok(JournalReadback {
        held: truth.len(),
        returned: after.len(),
        pruned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::Runner as _;

    const VICTIM: &str = "victim";

    fn ext(first: u8, second: u8) -> StorageIoExt {
        StorageIoExt::decode(&[first, second])
    }

    /// The byte 0 of a plan of `mode`, `class` and `victim` selectors.
    const fn first(mode: u8, class: u8, victim: u8) -> u8 {
        mode | class << 3 | victim << 6
    }

    /// The byte 1 of a plan of `rate`, `step` and `bit` selectors.
    const fn second(rate: u8, step: u8, bit: u8) -> u8 {
        rate | step << 3 | bit << 6
    }

    fn controller(tape: &[u8]) -> Arc<StorageFaultController> {
        Arc::new(StorageFaultController::new(VICTIM.to_string(), tape))
    }

    fn is_io(result: Result<impl Sized, Error>) -> bool {
        matches!(result, Err(Error::Io(_)))
    }

    #[test]
    fn the_empty_and_the_zero_bytes_are_off() {
        assert_eq!(StorageIoExt::decode(&[0; 2]), StorageIoExt::mild_default());
        let plan = StorageIoExt::mild_default().resolve();
        assert_eq!(plan, StorageIoPlan::OFF);
        assert_eq!(StorageIoPlan::default(), StorageIoPlan::OFF);
        assert!(plan.is_mild());
        for mode in 0..=3 {
            let plan = ext(first(mode, 7, 3), 0xff).resolve();
            assert_eq!(plan, StorageIoPlan::OFF, "{mode}");
        }
    }

    #[test]
    fn every_byte_string_round_trips() {
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                let ext = ext(a, b);
                let mut out = [0; 2];
                ext.encode(&mut out);
                assert_eq!(out, [a, b]);
                assert_eq!(StorageIoExt::decode(&out), ext);
            }
        }
    }

    #[test]
    fn the_mode_selector_splits_as_specified() {
        let modes: Vec<_> = (0..8).map(|mode| ext(mode, 0).mode()).collect();
        assert_eq!(
            modes,
            [
                StorageIoMode::Off,
                StorageIoMode::Off,
                StorageIoMode::Off,
                StorageIoMode::Off,
                StorageIoMode::IoError,
                StorageIoMode::IoError,
                StorageIoMode::Bitflip,
                StorageIoMode::IoErrorOnRestart,
            ]
        );
    }

    /// Every field of a plan comes from its selector, and each mode keeps
    /// only the fields it uses.
    #[test]
    fn every_selector_picks_its_field() {
        for class in 0..8 {
            for rate in 0..8 {
                for step in 0..8 {
                    for select in 0..4 {
                        let io = ext(first(4, class, select), second(rate, step, 3)).resolve();
                        assert_eq!(
                            io,
                            StorageIoPlan {
                                mode: StorageIoMode::IoError,
                                ops: OP_CLASSES[class as usize],
                                rate: RATES[rate as usize],
                                victim_select: select,
                                trigger_step: step,
                                bit: 0,
                            }
                        );
                        let restart = ext(first(7, class, select), second(rate, step, 3)).resolve();
                        assert_eq!(restart.ops, RESTART_OPS);
                        assert_eq!(restart.rate, RATES[rate as usize]);
                        assert_eq!(
                            (restart.victim_select, restart.trigger_step, restart.bit),
                            (select, step, 0)
                        );
                        let flip =
                            ext(first(6, class, select), second(rate, step, select)).resolve();
                        assert_eq!(
                            flip,
                            StorageIoPlan {
                                mode: StorageIoMode::Bitflip,
                                ops: Ops::NONE,
                                rate: 0,
                                victim_select: select,
                                trigger_step: step,
                                bit: select,
                            }
                        );
                    }
                }
            }
        }
        assert_eq!(OP_CLASSES[7], Ops::ALL);
        assert_eq!(
            Ops::NAMES
                .iter()
                .fold(Ops::NONE, |all, (op, _)| all.union(*op)),
            Ops::ALL
        );
    }

    #[test]
    fn the_victim_is_a_correct_validator_from_the_selector() {
        let plan = |select| StorageIoPlan {
            victim_select: select,
            ..ext(first(4, 0, 0), 0).resolve()
        };
        let victims: Vec<_> = (0..4).map(|select| plan(select).victim(4, 0)).collect();
        assert_eq!(victims, [0, 1, 2, 3]);
        let victims: Vec<_> = (0..4).map(|select| plan(select).victim(4, 1)).collect();
        assert_eq!(victims, [1, 2, 3, 1]);
        assert_eq!(plan(3).victim(2, 2), 2);
    }

    /// A second victim exists only for a plan that is not off, seven or more validators, two or
    /// more Byzantine ones and a non-empty tape; it is a correct validator other than the first
    /// victim, and each of those is drawn.
    #[test]
    fn the_second_victim_is_another_correct_validator() {
        let io = ext(first(4, 0, 0), 0).resolve();
        let tape =
            |seed: usize| -> Vec<u8> { (0..16).map(|i| (seed * 31 + i * 7) as u8).collect() };
        assert_eq!(StorageIoPlan::OFF.draw_second(7, 2, &tape(1)), None);
        assert_eq!(io.draw_second(6, 2, &tape(1)), None);
        assert_eq!(io.draw_second(7, 1, &tape(1)), None);
        assert_eq!(io.draw_second(4, 1, &tape(1)), None);
        assert_eq!(io.draw_second(7, 2, &[]), None);
        for select in 0..4 {
            let plan = StorageIoPlan {
                victim_select: select,
                ..io
            };
            let victim = plan.victim(7, 2);
            let mut seconds = BTreeSet::new();
            let mut modes = BTreeSet::new();
            let mut off = 0;
            for seed in 0..512 {
                let tape = tape(seed);
                match plan.draw_second(7, 2, &tape) {
                    Some((second, drawn)) => {
                        assert!((2..7).contains(&second), "{second}");
                        assert_ne!(second, victim);
                        assert!(!drawn.is_mild());
                        assert_eq!(plan.draw_second(7, 2, &tape), Some((second, drawn)));
                        seconds.insert(second);
                        modes.insert(format!("{:?}", drawn.mode));
                    }
                    None => off += 1,
                }
            }
            let others: BTreeSet<usize> = (2..7).filter(|v| *v != victim).collect();
            assert_eq!(seconds, others, "select {select}");
            assert_eq!(modes.len(), 3, "{modes:?}");
            assert!(off > 0);
        }
    }

    #[test]
    fn the_vector_names_every_field_without_spaces() {
        let io = ext(first(4, 3, 2), second(2, 3, 0)).resolve();
        assert_eq!(
            io.to_string(),
            "storage_io=io[ops=read+sync,rate=20%,victim=2,step=3]"
        );
        let all = ext(first(5, 7, 0), second(7, 0, 0)).resolve();
        assert_eq!(
            all.to_string(),
            "storage_io=io[ops=all,rate=100%,victim=0,step=0]"
        );
        let flip = ext(first(6, 0, 1), second(0, 2, 3)).resolve();
        assert_eq!(
            flip.to_string(),
            "storage_io=bitflip[victim=1,step=2,bit=3]"
        );
        let restart = ext(first(7, 0, 0), second(4, 1, 0)).resolve();
        assert_eq!(
            restart.to_string(),
            "storage_io=restart_io[rate=50%,victim=0,step=1]"
        );
        assert_eq!(StorageIoPlan::OFF.to_string(), "storage_io=default");
        assert_eq!(Ops::NONE.to_string(), "none");
        assert_eq!(RESTART_OPS.to_string(), "open+read+scan");
        for plan in [io, all, flip, restart] {
            assert!(!plan.to_string().contains(' '));
        }
    }

    /// Failures follow the stream of the tape at the armed rate, and a call
    /// that cannot fail draws nothing from it.
    #[test]
    fn the_failures_are_drawn_from_the_tape_at_the_armed_rate() {
        let tape: Vec<u8> = (0..64).collect();
        let (plain, interleaved) = (controller(&tape), controller(&tape));
        plain.arm(Ops::READ, 50);
        interleaved.arm(Ops::READ, 50);
        let mut plain_hits = Vec::new();
        let mut interleaved_hits = Vec::new();
        for _ in 0..1_000 {
            plain_hits.push(plain.inject(VICTIM, Ops::READ).is_err());
            assert!(interleaved.inject(VICTIM, Ops::WRITE).is_ok());
            assert!(interleaved.inject("other", Ops::READ).is_ok());
            interleaved_hits.push(interleaved.inject(VICTIM, Ops::READ).is_err());
        }
        assert_eq!(plain_hits, interleaved_hits);
        let hits = plain_hits.iter().filter(|hit| **hit).count();
        assert!((350..=650).contains(&hits), "{hits}");
        assert_eq!(plain.injected(), hits);

        let other = controller(&[0xff; 64]);
        other.arm(Ops::READ, 50);
        let other_hits: Vec<_> = (0..1_000)
            .map(|_| other.inject(VICTIM, Ops::READ).is_err())
            .collect();
        assert_ne!(other_hits, plain_hits);

        plain.disarm();
        assert!(plain.inject(VICTIM, Ops::READ).is_ok());
        plain.arm(Ops::READ, 100);
        plain.set_swallow(true);
        assert!(plain.inject(VICTIM, Ops::READ).is_ok());
        assert_eq!(plain.injected(), hits + 1);
        plain.set_swallow(false);
        plain.disarm();
        plain.arm(Ops::READ, 100);
        assert!((0..100).all(|_| plain.inject(VICTIM, Ops::READ).is_err()));
        assert_eq!(plain.failed_ops(), Ops::READ);
        plain.begin_incarnation();
        assert_eq!(plain.injected(), 0);
        assert_eq!(plain.failed_ops(), Ops::NONE);
        assert_eq!(plain.injected_total(), hits + 101);
    }

    /// Armed operations of the victim's context fail on its partition only,
    /// a failed write writes nothing, and a context without the controller
    /// never fails.
    #[test]
    fn the_wrapper_fails_only_armed_operations_on_the_victim_partition() {
        deterministic::Runner::default().start(|context| async move {
            let controller = controller(&[7; 8]);
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let other = StorageFaultContext::new(context.child("other"), None);

            let (blob, _) = victim.open(VICTIM, b"a").await.unwrap();
            blob.write_at(0, vec![1; 8], WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            controller.arm(Ops::WRITE, 100);
            assert!(is_io(
                blob.write_at(0, vec![2; 8], WriteOptions::default()).await
            ));
            assert_eq!(controller.injected(), 1);
            let read = blob.read_at(0, 8, ReadOptions::DONT_CACHE).await.unwrap();
            assert_eq!(read.coalesce().as_ref(), &[1; 8]);
            blob.sync().await.unwrap();
            let (elsewhere, _) = victim.open("elsewhere", b"a").await.unwrap();
            elsewhere
                .write_at(0, vec![3; 8], WriteOptions::default())
                .await
                .unwrap();
            let (unwrapped, _) = other.open(VICTIM, b"b").await.unwrap();
            unwrapped
                .write_at(0, vec![4; 8], WriteOptions::default())
                .await
                .unwrap();

            controller.arm(Ops::ALL, 100);
            assert!(is_io(victim.open(VICTIM, b"c").await));
            assert!(is_io(victim.scan(VICTIM).await));
            assert!(is_io(victim.remove(VICTIM, Some(b"a")).await));
            assert!(is_io(blob.read_at(0, 8, ReadOptions::DONT_CACHE).await));
            assert!(is_io(blob.resize(0).await));
            assert!(is_io(blob.sync().await));
            assert!(is_io(blob.start_sync().await.await));
            assert_eq!(controller.injected(), 8);
            assert_eq!(controller.failed_ops(), Ops::ALL);
            elsewhere.sync().await.unwrap();
            victim.scan("elsewhere").await.unwrap();
            unwrapped.sync().await.unwrap();
            unwrapped
                .read_at(0, 8, ReadOptions::DONT_CACHE)
                .await
                .unwrap();
            assert_eq!(other.scan(VICTIM).await.unwrap().len(), 2);

            controller.disarm();
            blob.sync().await.unwrap();
            assert_eq!(controller.injected(), 8);
        });
    }

    /// A flip toggles one bit of a non-final page of a blob with two pages
    /// or more, and leaves a partition without one unchanged.
    #[test]
    fn a_flip_toggles_one_bit_in_a_non_final_page() {
        deterministic::Runner::default().start(|context| async move {
            let controller = controller(&[9; 16]);
            assert_eq!(
                flip_closed_blob(&context, "missing", &controller, 0).await,
                None
            );
            let len = 3 * PHYSICAL_PAGE_SIZE + 5;
            let big: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let small = vec![0x5a; PHYSICAL_PAGE_SIZE as usize];
            for (name, bytes) in [(&b"small"[..], &small), (&b"big"[..], &big)] {
                let (blob, _) = context.open(VICTIM, name).await.unwrap();
                blob.write_at(0, bytes.clone(), WriteOptions::default())
                    .await
                    .unwrap();
                blob.sync().await.unwrap();
            }
            for bit in 0..4 {
                let before: Vec<u8> = read_all(&context, b"big").await;
                let flip = flip_closed_blob(&context, VICTIM, &controller, bit)
                    .await
                    .expect("a blob has two pages");
                assert_eq!(flip.name, b"big");
                assert_eq!(flip.mask, 1 << bit);
                assert!(flip.offset < 3 * PHYSICAL_PAGE_SIZE, "{flip:?}");
                let after = read_all(&context, b"big").await;
                let changed: Vec<usize> = (0..before.len())
                    .filter(|i| before[*i] != after[*i])
                    .collect();
                assert_eq!(changed, [flip.offset as usize]);
                assert_eq!(before[changed[0]] ^ after[changed[0]], flip.mask);
            }
            assert_eq!(read_all(&context, b"small").await, small);

            let (blob, _) = context.open("short", b"one").await.unwrap();
            blob.write_at(0, small.clone(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            assert_eq!(
                flip_closed_blob(&context, "short", &controller, 0).await,
                None
            );
        });
    }

    async fn read_all(context: &deterministic::Context, name: &[u8]) -> Vec<u8> {
        let (blob, len) = context.open(VICTIM, name).await.unwrap();
        blob.read_at(0, len as usize, ReadOptions::DONT_CACHE)
            .await
            .unwrap()
            .coalesce()
            .as_ref()
            .to_vec()
    }

    /// Under caught panics, the panic of a victim task in the poll that
    /// received an injected failure unwinds into the runtime and is counted;
    /// a victim panic without one, the panic of another victim task after a
    /// failure, a later panic of the task that received the failure, and a
    /// panic of a task the victim's context did not spawn are stray. The
    /// victim mark ends with the poll that unwound.
    #[test]
    fn only_a_panic_in_the_poll_that_received_a_failure_is_accepted() {
        let controller = controller(&[]);
        let _scope = scope(controller.clone());
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(|context| async move {
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let other = StorageFaultContext::new(context.child("other"), None);

            let stray = victim.child("task").spawn(|_| async move {
                panic!("a victim panic without a storage failure");
            });
            assert!(stray.await.is_err());
            assert_eq!(controller.accepted_panics(), 0);
            let message = take_stray_panic().expect("a stray panic");
            assert!(message.contains("without a storage failure"), "{message}");

            controller.arm(Ops::SCAN, 100);
            let stopped = victim.child("task").spawn(|context| async move {
                context.scan(VICTIM).await.expect("unable to scan");
            });
            assert!(stopped.await.is_err());
            assert_eq!(controller.injected(), 1);
            assert_eq!(controller.accepted_panics(), 1);
            assert_eq!(take_stray_panic(), None);

            let helper = other.child("task").spawn(|_| async move {
                panic!("a helper panic");
            });
            assert!(helper.await.is_err());
            assert_eq!(controller.accepted_panics(), 1);
            let message = take_stray_panic().expect("a stray panic");
            assert!(message.contains("a helper panic"), "{message}");

            // A task that survives its failure excuses neither another
            // victim task's panic nor its own panic in a later poll of the
            // same incarnation.
            let (failed_tx, failed_rx) = futures::channel::oneshot::channel();
            let (panic_tx, panic_rx) = futures::channel::oneshot::channel::<()>();
            let survivor = victim.child("task").spawn(|context| async move {
                assert!(context.scan(VICTIM).await.is_err());
                failed_tx.send(()).unwrap();
                let _ = panic_rx.await;
                panic!("a later panic of the task that survived its failure");
            });
            failed_rx.await.unwrap();
            assert_eq!(controller.injected(), 2);
            let sibling = victim.child("task").spawn(|_| async move {
                panic!("a panic of another victim task");
            });
            assert!(sibling.await.is_err());
            assert_eq!(controller.accepted_panics(), 1);
            let message = take_stray_panic().expect("a stray panic");
            assert!(message.contains("another victim task"), "{message}");

            panic_tx.send(()).unwrap();
            assert!(survivor.await.is_err());
            assert_eq!(controller.accepted_panics(), 1);
            let message = take_stray_panic().expect("a stray panic");
            assert!(message.contains("survived its failure"), "{message}");

            controller.begin_incarnation();
            assert_eq!(controller.accepted_panics(), 0);
        });
    }

    /// Under two controllers in force, each counts the failures injected into its own victim and
    /// the panics of its own victim's polls that received them. A failure one victim received
    /// excuses no panic of the other's tasks, also under the later-stop and carried allowances; a
    /// panic that carries one victim's delivered failure counts against that victim's controller.
    #[test]
    fn two_controllers_judge_the_panics_of_their_own_victims() {
        const FIRST: &str = "validator-a";
        const SECOND: &str = "validator-b";
        let first = Arc::new(StorageFaultController::new(FIRST.to_string(), &[]));
        let second = Arc::new(StorageFaultController::new(SECOND.to_string(), &[]));
        let _scope = scope_many(vec![first.clone(), second.clone()]);
        assert!(victim(FIRST).is_some_and(|c| Arc::ptr_eq(&c, &first)));
        assert!(victim(SECOND).is_some_and(|c| Arc::ptr_eq(&c, &second)));
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(|context| async move {
            let one = StorageFaultContext::new(context.child("first"), Some(first.clone()));
            let two = StorageFaultContext::new(context.child("second"), Some(second.clone()));

            // The first victim stops on its failure, and a storage call of the second's
            // succeeds beside it.
            first.arm(Ops::OPEN.union(Ops::SCAN), 100);
            let stopped = one.child("task").spawn(|context| async move {
                context.scan(FIRST).await.expect("unable to scan");
            });
            let running = two
                .child("task")
                .spawn(|context| async move { context.open(SECOND, b"blob").await.map(|_| ()) });
            assert!(stopped.await.is_err());
            assert!(running.await.expect("the second victim runs").is_ok());
            assert_eq!((first.injected(), second.injected()), (1, 0));
            assert_eq!((first.accepted_panics(), second.accepted_panics()), (1, 0));
            assert_eq!(take_stray_panic(), None);

            // With the first victim's failure delivered, a panic of the second victim's task
            // is stray, also when the first controller accepts later stops and carried
            // failures.
            first.set_accept_after_delivery(true);
            first.set_accept_carried_failures(true);
            let stray = two.child("task").spawn(|_| async move {
                panic!("a panic of the second victim beside the first one's failure");
            });
            assert!(stray.await.is_err());
            assert_eq!((first.accepted_panics(), second.accepted_panics()), (1, 0));
            assert_eq!((first.carried_panics(), second.carried_panics()), (0, 0));
            let message = take_stray_panic().expect("a stray panic");
            assert!(message.contains("second victim beside"), "{message}");

            // A panic of the second victim's task that carries the first victim's delivered
            // failure counts as carried against the first controller.
            let carried = format!("storage_io: injected {} failure on {FIRST}", Ops::SCAN);
            let carrier = two.child("task").spawn(move |_| async move {
                panic!("stopped on {carried}");
            });
            assert!(carrier.await.is_err());
            assert_eq!((first.carried_panics(), second.carried_panics()), (1, 0));
            assert_eq!((first.accepted_panics(), second.accepted_panics()), (1, 0));
            assert_eq!(take_stray_panic(), None);

            // The second victim stops on its own failure, counted by its controller only.
            first.disarm();
            second.arm(Ops::SCAN, 100);
            let stopped = two.child("task").spawn(|context| async move {
                context.scan(SECOND).await.expect("unable to scan");
            });
            assert!(stopped.await.is_err());
            assert_eq!((first.injected(), second.injected()), (1, 1));
            assert_eq!((first.accepted_panics(), second.accepted_panics()), (1, 1));
            assert_eq!(take_stray_panic(), None);

            // A new incarnation of one victim forgets only its own counts.
            second.begin_incarnation();
            assert_eq!((first.injected(), second.injected()), (1, 0));
            assert_eq!((first.accepted_panics(), second.accepted_panics()), (1, 0));
        });
    }

    /// Runs `body` on a deterministic runtime with caught panics, inside a
    /// tear scope, a suspended-sync scope and a [`scope`] of `controller`, so
    /// [`engine_storage`] builds the engine's full stack.
    fn with_engine_scopes<F, Fut>(controller: &Arc<StorageFaultController>, body: F)
    where
        F: FnOnce(deterministic::Context) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let _faults = scope(controller.clone());
        let _tear = crate::single_node_tear::scope();
        let _suspend = crate::yielding_sync::scope(crate::yielding_sync::SYNC_SUSPEND_TURNS);
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(body);
    }

    /// In the engine's stack, opening a non-empty victim blob seeds the tear
    /// shadow below the faults: an armed read fails the caller's read, not
    /// the open.
    #[test]
    fn an_armed_read_fails_the_engine_reads_but_not_the_open() {
        let controller = controller(&[]);
        let armed = controller.clone();
        with_engine_scopes(&controller, |context| async move {
            let stack = engine_storage(context.child("victim"), VICTIM);
            let (blob, _) = stack.open(VICTIM, b"a").await.unwrap();
            blob.write_at(0, vec![1; 8], WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            armed.arm(Ops::READ, 100);
            let (blob, len) = stack.open(VICTIM, b"a").await.unwrap();
            assert_eq!(len, 8);
            assert_eq!(armed.injected(), 0);
            assert!(is_io(blob.read_at(0, 8, ReadOptions::DONT_CACHE).await));
            assert_eq!(armed.injected(), 1);
        });
    }

    /// In the engine's stack, a synced write is faulted once as a write and
    /// as a sync, before any byte reaches the suspension or the shadow: it
    /// writes nothing. An empty write is not faulted.
    #[test]
    fn a_failed_synced_write_of_the_engine_stack_writes_nothing() {
        let controller = controller(&[]);
        let armed = controller.clone();
        with_engine_scopes(&controller, |context| async move {
            let stack = engine_storage(context.child("victim"), VICTIM);
            let (blob, _) = stack.open(VICTIM, b"a").await.unwrap();
            blob.write_at(0, vec![1; 8], WriteOptions::SYNC)
                .await
                .unwrap();

            // An empty write changes nothing, so it cannot fail.
            armed.arm(Ops::WRITE.union(Ops::SYNC), 100);
            blob.write_at(8, Vec::<u8>::new(), WriteOptions::SYNC)
                .await
                .unwrap();
            assert_eq!(armed.injected(), 0);
            armed.disarm();

            for ops in [Ops::SYNC, Ops::WRITE] {
                armed.begin_incarnation();
                armed.arm(ops, 100);
                assert!(is_io(
                    blob.write_at(0, vec![2; 8], WriteOptions::SYNC).await
                ));
                assert_eq!(armed.injected(), 1);
                assert_eq!(armed.failed_ops(), ops);
                armed.disarm();
                let read = blob.read_at(0, 8, ReadOptions::DONT_CACHE).await.unwrap();
                assert_eq!(read.coalesce().as_ref(), &[1; 8]);
            }
        });
    }

    /// In the engine's stack, a started sync that fails delivers its failure
    /// to the task that awaits its handle, whose panic is accepted.
    #[test]
    fn a_failed_start_sync_of_the_engine_stack_reaches_its_awaiting_task() {
        let controller = controller(&[]);
        let armed = controller.clone();
        let observed = controller.clone();
        with_engine_scopes(&controller, |context| async move {
            let stack = engine_storage(context.child("victim"), VICTIM);
            let engine = stack.child("engine").spawn(|context| async move {
                let (blob, _) = context.open(VICTIM, b"a").await.unwrap();
                blob.write_at(0, vec![1; 8], WriteOptions::default())
                    .await
                    .unwrap();
                armed.arm(Ops::SYNC, 100);
                let sync = blob.start_sync().await;
                context.sleep(Duration::from_millis(1)).await;
                sync.await.expect("unable to sync");
            });
            assert!(engine.await.is_err());
            assert_eq!(observed.injected(), 1);
            assert_eq!(observed.accepted_panics(), 1);
            assert_eq!(take_stray_panic(), None);
        });
    }

    /// A failed sync counts as observed only when its handle is awaited: a
    /// handle dropped unawaited stays injected and unobserved, and a swallowed
    /// failure counts as observed at once.
    #[test]
    fn a_failed_sync_is_observed_when_its_handle_is_awaited() {
        let controller = controller(&[]);
        let _scope = scope(controller.clone());
        deterministic::Runner::default().start(|context| async move {
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let (blob, _) = victim.open(VICTIM, b"a").await.unwrap();
            controller.arm(Ops::SYNC, 100);
            drop(blob.start_sync().await);
            assert_eq!((controller.injected(), controller.observed()), (1, 0));
            let sync = blob.start_sync().await;
            assert_eq!((controller.injected(), controller.observed()), (2, 0));
            assert!(is_io(sync.await));
            assert_eq!((controller.injected(), controller.observed()), (2, 1));
            controller.set_swallow(true);
            assert!(!is_io(blob.start_sync().await.await));
            assert_eq!((controller.injected(), controller.observed()), (3, 2));
            controller.begin_incarnation();
            assert_eq!((controller.injected(), controller.observed()), (0, 0));
        });
    }

    /// In the engine's stack, a started read draws its failure when its
    /// handle is awaited: an abandoned read injects nothing, and an awaited
    /// one delivers its failure to the awaiting poll, whose panic is
    /// accepted.
    #[test]
    fn a_started_read_of_the_engine_stack_fails_when_awaited() {
        let controller = controller(&[]);
        let armed = controller.clone();
        let observed = controller.clone();
        with_engine_scopes(&controller, |context| async move {
            let stack = engine_storage(context.child("victim"), VICTIM);
            let engine = stack.child("engine").spawn(|context| async move {
                let (blob, _) = context.open(VICTIM, b"a").await.unwrap();
                blob.write_at(0, vec![1; 8], WriteOptions::SYNC)
                    .await
                    .unwrap();
                armed.arm(Ops::READ, 100);
                drop(
                    blob.start_read_many(&[(0, 8)], ReadOptions::DONT_CACHE)
                        .await,
                );
                assert_eq!(armed.injected(), 0);
                let read = blob
                    .start_read_many(&[(0, 8)], ReadOptions::DONT_CACHE)
                    .await;
                context.sleep(Duration::from_millis(1)).await;
                read.await.expect("unable to read");
            });
            assert!(engine.await.is_err());
            assert_eq!(observed.injected(), 1);
            assert_eq!(observed.accepted_panics(), 1);
            assert_eq!(take_stray_panic(), None);
        });
    }

    /// In the engine's stack, a started read the storage fails keeps the
    /// storage's error and injects nothing, and an empty one draws nothing;
    /// only a non-empty read the storage completed fails as injected.
    #[test]
    fn a_started_read_keeps_the_storage_error_and_skips_empty_batches() {
        let controller = controller(&[]);
        let armed = controller.clone();
        with_engine_scopes(&controller, |context| async move {
            let stack = engine_storage(context.child("victim"), VICTIM);
            let (blob, _) = stack.open(VICTIM, b"a").await.unwrap();
            blob.write_at(0, vec![1; 8], WriteOptions::SYNC)
                .await
                .unwrap();
            armed.arm(Ops::READ, 100);

            let past_end = blob
                .start_read_many(&[(0, 9)], ReadOptions::DONT_CACHE)
                .await;
            assert!(matches!(past_end.await, Err(Error::BlobInsufficientLength)));
            let empty = blob.start_read_many(&[], ReadOptions::DONT_CACHE).await;
            assert!(empty.await.unwrap().is_empty());
            assert_eq!(armed.injected(), 0);

            let read = blob
                .start_read_many(&[(0, 8)], ReadOptions::DONT_CACHE)
                .await;
            assert!(is_io(read.await));
            assert_eq!(armed.injected(), 1);
        });
    }

    /// A plan armed once fails the first operation its draw hits and then
    /// disarms, also when that failure is swallowed; a plan armed for every
    /// draw fails the next operation too, after `swallow_next` swallowed one.
    #[test]
    fn a_plan_armed_once_injects_one_failure() {
        deterministic::Runner::default().start(|context| async move {
            let controller = controller(&[]);
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let (blob, _) = victim.open(VICTIM, b"a").await.unwrap();

            controller.arm_once(Ops::WRITE, 100);
            assert!(is_io(
                blob.write_at(0, vec![1; 8], WriteOptions::default()).await
            ));
            assert!(!controller.is_armed());
            blob.write_at(0, vec![1; 8], WriteOptions::default())
                .await
                .unwrap();
            assert_eq!(controller.injected(), 1);

            for once in [true, false] {
                controller.begin_incarnation();
                if once {
                    controller.arm_once(Ops::WRITE, 100);
                } else {
                    controller.arm(Ops::WRITE, 100);
                }
                controller.swallow_next();
                blob.write_at(0, vec![2; 8], WriteOptions::default())
                    .await
                    .unwrap();
                let second = blob.write_at(0, vec![3; 8], WriteOptions::default()).await;
                assert_eq!(is_io(second), !once, "once={once}");
                assert_eq!(controller.injected(), if once { 1 } else { 2 });
                controller.disarm();
            }
        });
    }

    /// A prefix controller matches each prefix and every partition named
    /// `{prefix}-...`, never a sibling prefix; an exact controller matches its
    /// partition only.
    #[test]
    fn a_prefix_controller_matches_its_prefixes_and_their_partitions() {
        let prefixes = StorageFaultController::new_prefixes(
            vec!["validator-1".to_string(), "engine-1".to_string()],
            &[],
        );
        for partition in [
            "validator-1",
            "validator-1-finalized-blocks-ordinal",
            "engine-1",
            "engine-1-e2",
        ] {
            assert!(prefixes.matches_partition(partition), "{partition}");
        }
        for partition in [
            "validator-10",
            "validator-10-finalized-blocks-ordinal",
            "validator-2",
            "validator-",
            "validator",
            "engine-11",
            "xvalidator-1",
            "",
        ] {
            assert!(!prefixes.matches_partition(partition), "{partition}");
        }
        let exact = controller(&[]);
        assert!(exact.matches_partition(VICTIM));
        assert!(!exact.matches_partition("victim-journal"));
        assert!(!StorageFaultController::new_prefixes(Vec::new(), &[]).matches_partition(""));
    }

    /// In a scope of a prefix controller, [`wrap_context`] fails armed
    /// operations on every partition under the prefix it was built for, and
    /// a context built for another prefix forwards every call.
    #[test]
    fn wrapped_contexts_fail_only_under_the_victim_prefixes() {
        let controller = Arc::new(StorageFaultController::new_prefixes(
            vec!["validator-1".to_string()],
            &[],
        ));
        let armed = controller.clone();
        let _scope = scope(controller);
        deterministic::Runner::default().start(|context| async move {
            let victim = wrap_context(context.child("victim"), "validator-1");
            let sibling = wrap_context(context.child("sibling"), "validator-10");
            armed.arm(Ops::OPEN, 100);
            let Err(Error::Io(error)) = victim.open("validator-1-blocks", b"a").await else {
                panic!("the victim's open fails");
            };
            assert!(error.to_string().contains("validator-1-blocks"), "{error}");
            sibling.open("validator-10-blocks", b"a").await.unwrap();
            // The victim's context opens a partition outside its prefixes
            // without a fault.
            victim.open("validator-10-blocks", b"b").await.unwrap();
            assert_eq!(armed.injected(), 1);
        });
    }

    /// The fixed delay of [`every_delay`].
    const LATENCY: Duration = Duration::from_millis(5);

    /// A storage-latency controller that delays every operation by [`LATENCY`].
    fn every_delay() -> Arc<crate::storage_latency::StorageLatencyController> {
        Arc::new(crate::storage_latency::StorageLatencyController::new(
            crate::storage_latency::StorageLatencyPlan::Sampled {
                rate_pct: 100,
                min_delay: LATENCY,
                max_delay: LATENCY,
            },
            commonware_utils::FuzzRng::new(vec![7; 32]),
        ))
    }

    /// The simulated time `future` takes, with its output.
    async fn timed<F: Future>(
        context: &deterministic::Context,
        future: F,
    ) -> (Duration, F::Output) {
        let start = context.current();
        let output = future.await;
        let elapsed = context
            .current()
            .duration_since(start)
            .expect("the clock never goes back");
        (elapsed, output)
    }

    /// The operations `latency` drew a delay for.
    fn drawn(latency: &crate::storage_latency::StorageLatencyController) -> u64 {
        let counters = latency.counters();
        assert_eq!(counters.ops, counters.delayed);
        counters.ops
    }

    /// In the engine's stack, under a storage-latency scope, an operation
    /// the fault wrapper fails returns at once and draws no delay, and every
    /// other one waits its delay; a started read waits its delay before its
    /// failure is drawn.
    #[test]
    fn engine_storage_delays_what_its_fault_wrapper_passes() {
        let controller = controller(&[]);
        let armed = controller.clone();
        let latency = every_delay();
        let _latency = crate::storage_latency::scope(Some(latency.clone()));
        with_engine_scopes(&controller, move |context| async move {
            let stack = engine_storage(context.child("victim"), VICTIM);
            let (elapsed, opened) = timed(&context, stack.open(VICTIM, b"a")).await;
            let (blob, _) = opened.unwrap();
            assert!(elapsed >= LATENCY, "the open took {elapsed:?}");
            let (elapsed, written) = timed(
                &context,
                blob.write_at(0, vec![1; 8], WriteOptions::default()),
            )
            .await;
            written.unwrap();
            assert!(elapsed >= LATENCY, "the write took {elapsed:?}");
            let (elapsed, synced) = timed(&context, blob.sync()).await;
            synced.unwrap();
            assert!(elapsed >= LATENCY, "the sync took {elapsed:?}");
            assert_eq!(drawn(&latency), 3);

            armed.arm(Ops::READ.union(Ops::WRITE).union(Ops::SYNC), 100);
            let (elapsed, read) =
                timed(&context, blob.read_at(0, 8, ReadOptions::DONT_CACHE)).await;
            assert!(is_io(read));
            assert_eq!(elapsed, Duration::ZERO);
            let (elapsed, written) = timed(
                &context,
                blob.write_at(0, vec![2; 8], WriteOptions::default()),
            )
            .await;
            assert!(is_io(written));
            assert_eq!(elapsed, Duration::ZERO);
            let (elapsed, synced) = timed(&context, blob.sync()).await;
            assert!(is_io(synced));
            assert_eq!(elapsed, Duration::ZERO);
            let (elapsed, synced) = timed(&context, async { blob.start_sync().await.await }).await;
            assert!(is_io(synced));
            assert_eq!(elapsed, Duration::ZERO);
            assert_eq!(drawn(&latency), 3);
            assert_eq!(armed.injected(), 4);

            let (elapsed, read) = timed(&context, async {
                blob.start_read_many(&[(0, 8)], ReadOptions::DONT_CACHE)
                    .await
                    .await
            })
            .await;
            assert!(is_io(read));
            assert!(elapsed >= LATENCY, "the started read took {elapsed:?}");
            assert_eq!(drawn(&latency), 4);
            assert_eq!(armed.injected(), 5);

            armed.disarm();
            let (elapsed, read) =
                timed(&context, blob.read_at(0, 8, ReadOptions::DONT_CACHE)).await;
            assert_eq!(read.unwrap().coalesce().as_ref(), &[1; 8]);
            assert!(elapsed >= LATENCY, "the read took {elapsed:?}");
            assert_eq!(drawn(&latency), 5);
        });
    }

    /// In a scope of a prefix controller and a storage-latency scope,
    /// [`wrap_context`] fails armed operations under its prefix at once,
    /// with no delay drawn, and delays every other one.
    #[test]
    fn wrap_context_delays_what_its_fault_wrapper_passes() {
        let controller = Arc::new(StorageFaultController::new_prefixes(
            vec!["validator-1".to_string()],
            &[],
        ));
        let armed = controller.clone();
        let latency = every_delay();
        let _scope = scope(controller);
        let _latency = crate::storage_latency::scope(Some(latency.clone()));
        deterministic::Runner::default().start(|context| async move {
            let victim = wrap_context(context.child("victim"), "validator-1");
            let sibling = wrap_context(context.child("sibling"), "validator-10");
            armed.arm(Ops::OPEN.union(Ops::SCAN).union(Ops::REMOVE), 100);
            let (elapsed, opened) = timed(&context, victim.open("validator-1-blocks", b"a")).await;
            assert!(is_io(opened));
            let (scan_elapsed, scanned) = timed(&context, victim.scan("validator-1-blocks")).await;
            assert!(is_io(scanned));
            let (remove_elapsed, removed) =
                timed(&context, victim.remove("validator-1-blocks", None)).await;
            assert!(is_io(removed));
            assert_eq!(
                (elapsed, scan_elapsed, remove_elapsed),
                (Duration::ZERO, Duration::ZERO, Duration::ZERO)
            );
            assert_eq!(drawn(&latency), 0);
            assert_eq!(armed.injected(), 3);

            let (elapsed, opened) =
                timed(&context, sibling.open("validator-10-blocks", b"a")).await;
            opened.unwrap();
            assert!(elapsed >= LATENCY, "the sibling's open took {elapsed:?}");
            assert_eq!(drawn(&latency), 1);

            armed.disarm();
            let (elapsed, opened) = timed(&context, victim.open("validator-1-blocks", b"a")).await;
            let (blob, _) = opened.unwrap();
            assert!(elapsed >= LATENCY, "the victim's open took {elapsed:?}");
            drop(blob);
            let (elapsed, scanned) = timed(&context, victim.scan("validator-1-blocks")).await;
            assert_eq!(scanned.unwrap(), vec![b"a".to_vec()]);
            assert!(elapsed >= LATENCY, "the victim's scan took {elapsed:?}");
            let (elapsed, removed) =
                timed(&context, victim.remove("validator-1-blocks", None)).await;
            removed.unwrap();
            assert!(elapsed >= LATENCY, "the victim's remove took {elapsed:?}");
            assert_eq!(drawn(&latency), 4);
            assert_eq!(armed.injected(), 3);
        });
    }

    /// The multi-partition flip draws among the blobs of two pages or more of
    /// every partition and toggles one bit in a non-final page of the blob
    /// it names; a missing partition and short blobs hold no candidate.
    #[test]
    fn a_flip_across_partitions_toggles_one_bit_of_a_multi_page_blob() {
        deterministic::Runner::default().start(|context| async move {
            let controller = controller(&[3; 16]);
            let partitions = ["first", "missing", "second"].map(String::from);
            assert_eq!(
                flip_closed_blob_in(&context, &partitions, &controller, 0).await,
                None
            );
            let short = vec![0x5a; PHYSICAL_PAGE_SIZE as usize];
            let long = |seed: u64, pages: u64| -> Vec<u8> {
                (0..pages * PHYSICAL_PAGE_SIZE + 7)
                    .map(|i| ((i + seed) % 251) as u8)
                    .collect()
            };
            let blobs = [
                ("first", &b"short"[..], short.clone()),
                ("first", &b"long"[..], long(1, 2)),
                ("second", &b"long"[..], long(2, 3)),
            ];
            for (partition, name, bytes) in &blobs {
                let (blob, _) = context.open(partition, name).await.unwrap();
                blob.write_at(0, bytes.clone(), WriteOptions::default())
                    .await
                    .unwrap();
                blob.sync().await.unwrap();
            }
            let mut flipped = BTreeSet::new();
            for bit in 0..16 {
                let before = read_blobs(&context, &blobs).await;
                let (partition, flip) =
                    flip_closed_blob_in(&context, &partitions, &controller, bit)
                        .await
                        .expect("two blobs have two pages");
                let after = read_blobs(&context, &blobs).await;
                assert_eq!(flip.name, b"long");
                assert_eq!(flip.mask, 1 << (bit % 8));
                let changed: Vec<(usize, usize)> = (0..blobs.len())
                    .flat_map(|blob| {
                        let (before, after) = (&before[blob], &after[blob]);
                        (0..before.len())
                            .filter(move |i| before[*i] != after[*i])
                            .map(move |i| (blob, i))
                    })
                    .collect();
                let blob = if partition == "first" { 1 } else { 2 };
                assert_eq!(changed, [(blob, flip.offset as usize)]);
                let final_page = (before[blob].len() as u64 - 1) / PHYSICAL_PAGE_SIZE;
                assert!(flip.offset < final_page * PHYSICAL_PAGE_SIZE, "{flip:?}");
                flipped.insert(partition);
            }
            assert_eq!(flipped, BTreeSet::from(["first".into(), "second".into()]));
        });
    }

    async fn read_blobs(
        context: &deterministic::Context,
        blobs: &[(&str, &[u8], Vec<u8>)],
    ) -> Vec<Vec<u8>> {
        let mut read = Vec::new();
        for (partition, name, _) in blobs {
            let (blob, len) = context.open(partition, name).await.unwrap();
            read.push(
                blob.read_at(0, len as usize, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref()
                    .to_vec(),
            );
        }
        read
    }

    /// The corruption errors of the hook tests: a checksum mismatch as the storage displays it.
    const CORRUPTED: &[&str] = &["checksum mismatch: expected="];

    /// The corruption stops of the hook tests: a fixed message that names no error.
    const STOPPED: &[&str] = &["failed to initialize verified archive"];

    /// A message that holds a corruption error as the storage renders it.
    fn corrupted_message() -> String {
        format!(
            "failed to get block: journal error: {}",
            commonware_storage::journal::Error::ChecksumMismatch(1, 2)
        )
    }

    /// Spawns a task through `context` that panics with `message`.
    fn panic_in(
        context: &StorageFaultContext<deterministic::Context>,
        message: String,
    ) -> Handle<()> {
        context.child("task").spawn(move |_| async move {
            panic!("{message}");
        })
    }

    /// Spawns a task through `context` that panics with a payload that is not a string.
    fn panic_any_in(context: &StorageFaultContext<deterministic::Context>) -> Handle<()> {
        context.child("task").spawn(|_| async move {
            panic::panic_any(0usize);
        })
    }

    /// Spawns a task through `context` that indexes past the end of a vector.
    fn index_out_of_bounds_in(context: &StorageFaultContext<deterministic::Context>) -> Handle<()> {
        context.child("task").spawn(|_| async move {
            let values = std::hint::black_box(vec![0u8; 2]);
            let _ = values[values.len() + 1];
        })
    }

    /// Asserts that the last panic was stray, with a message that contains `fragment`, and that
    /// the controller accepted `accepted` victim panics in this incarnation.
    fn assert_stray(controller: &StorageFaultController, fragment: &str, accepted: usize) {
        let message = take_stray_panic().expect("a stray panic");
        assert!(message.contains(fragment), "{message}");
        assert_eq!(controller.accepted_panics(), accepted);
    }

    /// While victim panics are accepted, a victim task's panic that holds a corruption error or
    /// is a corruption stop unwinds and is counted without an injected failure; a victim panic
    /// with another message (an unrelated assertion, an index out of bounds, a teardown, a
    /// corruption stop's text followed by more, a payload that is not a string) and a panic of a
    /// task the victim's context did not spawn stay stray; once the acceptance ends, a
    /// corruption panic of a victim task is stray again.
    #[test]
    fn accepted_victim_panics_need_a_corruption_error() {
        let controller = controller(&[]);
        controller.set_corruption_errors(CORRUPTED);
        controller.set_corruption_stops(STOPPED);
        let _scope = scope(controller.clone());
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(|context| async move {
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let other = StorageFaultContext::new(context.child("other"), None);
            controller.set_accept_victim_panics(true);
            assert!(panic_in(&victim, corrupted_message()).await.is_err());
            assert!(panic_in(&victim, STOPPED[0].into()).await.is_err());
            assert_eq!(controller.accepted_panics(), 2);
            assert_eq!(controller.injected(), 0);
            assert_eq!(take_stray_panic(), None);

            let longer = format!("{}: mailbox closed", STOPPED[0]);
            for unrelated in [
                "unrelated invariant failed",
                "mailbox closed",
                longer.as_str(),
            ] {
                assert!(panic_in(&victim, unrelated.into()).await.is_err());
                assert_stray(&controller, unrelated, 2);
            }
            assert!(index_out_of_bounds_in(&victim).await.is_err());
            assert_stray(&controller, "index out of bounds", 2);
            assert!(panic_any_in(&victim).await.is_err());
            assert_stray(&controller, "panicked at", 2);
            assert!(panic_in(&other, corrupted_message()).await.is_err());
            assert_stray(&controller, "checksum mismatch", 2);

            controller.set_accept_victim_panics(false);
            assert!(panic_in(&victim, corrupted_message()).await.is_err());
            assert_stray(&controller, "checksum mismatch", 2);
        });
    }

    /// With acceptance after delivery, a victim panic before any delivery and after a
    /// swallowed failure stays stray. After a delivered failure, until the incarnation ends, the
    /// panic of another victim task in a later poll is accepted when its message carries the
    /// delivered storage error, and stays stray with any other message (an unrelated assertion,
    /// an index out of bounds, a teardown, a corruption error, which only a corrupted
    /// incarnation accepts, a payload that is not a string); a panic outside the victim stays
    /// stray.
    #[test]
    fn after_a_delivery_a_victim_panic_must_carry_the_failure() {
        let controller = controller(&[]);
        controller.set_accept_after_delivery(true);
        controller.set_corruption_errors(CORRUPTED);
        let _scope = scope(controller.clone());
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(|context| async move {
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let other = StorageFaultContext::new(context.child("other"), None);

            assert!(
                panic_in(&victim, "failed to sync: io error".into())
                    .await
                    .is_err()
            );
            assert_stray(&controller, "failed to sync", 0);

            controller.arm(Ops::SCAN, 100);
            controller.set_swallow(true);
            assert!(!is_io(victim.scan(VICTIM).await));
            let swallowed =
                format!("failed to scan: storage_io: injected scan failure on {VICTIM}");
            assert!(panic_in(&victim, swallowed.clone()).await.is_err());
            assert_stray(&controller, "failed to scan", 0);

            controller.set_swallow(false);
            let survivor = victim.child("task").spawn(|context| async move {
                context.scan(VICTIM).await.expect_err("an injected failure")
            });
            let delivered = survivor.await.expect("the survivor returns its failure");
            controller.disarm();
            let carried =
                || format!("failed to persist: journal error: runtime error: {delivered}");
            assert!(panic_in(&victim, carried()).await.is_err());
            assert_eq!(controller.accepted_panics(), 1);
            assert_eq!(take_stray_panic(), None);

            for unrelated in ["unrelated invariant failed", "mailbox closed"] {
                assert!(panic_in(&victim, unrelated.into()).await.is_err());
                assert_stray(&controller, unrelated, 1);
            }
            assert!(index_out_of_bounds_in(&victim).await.is_err());
            assert_stray(&controller, "index out of bounds", 1);
            assert!(panic_in(&victim, corrupted_message()).await.is_err());
            assert_stray(&controller, "checksum mismatch", 1);
            assert!(panic_any_in(&victim).await.is_err());
            assert_stray(&controller, "panicked at", 1);
            assert!(panic_in(&other, carried()).await.is_err());
            assert_stray(&controller, "failed to persist", 1);

            controller.begin_incarnation();
            assert!(panic_in(&victim, carried()).await.is_err());
            assert_stray(&controller, "failed to persist", 0);
        });
    }

    /// A corruption error holds a message that contains its fragment, a corruption stop holds
    /// only the message it equals, and an empty entry of either is refused.
    #[test]
    fn a_corruption_error_is_a_fragment_the_message_contains() {
        let controller = controller(&[]);
        assert!(!controller.holds_corruption(&corrupted_message()));
        controller.set_corruption_errors(CORRUPTED);
        assert!(controller.holds_corruption(&corrupted_message()));
        assert!(!controller.holds_corruption("checksum mismatch"));

        assert!(!controller.holds_corruption(STOPPED[0]));
        controller.set_corruption_stops(STOPPED);
        assert!(controller.holds_corruption(STOPPED[0]));
        assert!(!controller.holds_corruption(&format!("{}: mailbox closed", STOPPED[0])));
        assert!(!controller.holds_corruption(&format!("a {}", STOPPED[0])));

        let refused = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            controller.set_corruption_errors(&[""])
        }));
        assert!(refused.is_err());
        let refused = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            controller.set_corruption_stops(&[""])
        }));
        assert!(refused.is_err());
    }

    /// With carried failures accepted, a panic outside the victim's tasks that
    /// carries the exact error of a failure delivered in this incarnation is
    /// accepted and counted apart from victim-task panics; one that carries
    /// another partition's error, a swallowed failure's error or a previous
    /// incarnation's error stays stray.
    #[test]
    fn only_a_panic_carrying_a_failure_delivered_in_the_incarnation_is_accepted() {
        let controller = controller(&[]);
        controller.set_accept_carried_failures(true);
        let _scope = scope(controller.clone());
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(|context| async move {
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let other = StorageFaultContext::new(context.child("other"), None);
            let panic_in_other = |message: String| {
                other.child("task").spawn(move |_| async move {
                    panic!("failed to sync: {message}");
                })
            };
            let error =
                |partition: &str| format!("storage_io: injected scan failure on {partition}");
            controller.arm(Ops::SCAN, 100);

            controller.set_swallow(true);
            assert!(!is_io(victim.scan(VICTIM).await));
            assert!(panic_in_other(error(VICTIM)).await.is_err());
            let message = take_stray_panic().expect("a stray panic");
            assert!(message.contains("failed to sync"), "{message}");
            controller.set_swallow(false);

            let delivered = victim.scan(VICTIM).await.expect_err("an injected failure");
            assert!(
                panic_in_other(format!("io error: {delivered}"))
                    .await
                    .is_err()
            );
            assert_eq!(controller.carried_panics(), 1);
            assert_eq!(controller.accepted_panics(), 0);
            assert_eq!(take_stray_panic(), None);

            for carried in [error(&format!("{VICTIM}-other")), error("bystander")] {
                assert!(panic_in_other(carried.clone()).await.is_err());
                let message = take_stray_panic().expect("a stray panic");
                assert!(message.contains(&carried), "{message}");
            }

            controller.begin_incarnation();
            assert!(
                panic_in_other(format!("io error: {delivered}"))
                    .await
                    .is_err()
            );
            assert_eq!(controller.carried_panics(), 0);
            let message = take_stray_panic().expect("a stray panic");
            assert!(message.contains("failed to sync"), "{message}");
        });
    }

    /// A future awaited under [`victim_poll`] in the caller's task is a
    /// victim poll: its panic on an injected failure is accepted and unwinds
    /// to the caller's catch, and a panic without one stays stray.
    #[test]
    fn a_victim_poll_accepts_a_panic_on_an_injected_failure_in_the_callers_task() {
        use futures::FutureExt as _;
        let controller = controller(&[]);
        let _scope = scope(controller.clone());
        deterministic::Runner::default().start(|context| async move {
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            controller.arm(Ops::OPEN, 100);
            let stopped = panic::AssertUnwindSafe(victim_poll(async {
                victim
                    .open(VICTIM, b"a")
                    .await
                    .expect("the victim's open fails");
            }))
            .catch_unwind()
            .await;
            assert!(stopped.is_err());
            assert_eq!(controller.accepted_panics(), 1);
            assert_eq!(take_stray_panic(), None);

            controller.disarm();
            let stray = panic::AssertUnwindSafe(victim_poll(async {
                panic!("a start panic without a failure");
            }))
            .catch_unwind()
            .await;
            assert!(stray.is_err());
            assert_eq!(controller.accepted_panics(), 1);
            let message = take_stray_panic().expect("a stray panic");
            assert!(message.contains("without a failure"), "{message}");
        });
    }

    /// An exempt class of operations draws nothing and never fails on the
    /// partitions that contain the fragment; it still fails elsewhere, and
    /// the other classes fail there.
    #[test]
    fn an_exempt_operation_never_fails_on_its_partitions() {
        let controller = Arc::new(StorageFaultController::new_prefixes(
            vec!["validator-1".to_string()],
            &[],
        ));
        controller.exempt(Ops::SCAN, "-cache-");
        controller.arm(Ops::SCAN.union(Ops::REMOVE), 100);
        let recorded = controller.clone();
        let _scope = scope(controller);
        deterministic::Runner::default().start(|context| async move {
            let victim = wrap_context(context.child("victim"), "validator-1");
            assert!(matches!(
                victim.scan("validator-1-cache-a").await,
                Err(Error::PartitionMissing(_))
            ));
            assert!(matches!(
                victim.remove("validator-1-cache-a", None).await,
                Err(Error::Io(_))
            ));
            assert!(matches!(
                victim.scan("validator-1-blocks").await,
                Err(Error::Io(_))
            ));
        });
        assert_eq!(recorded.injected(), 2);
    }

    /// The controller records each victim partition its contexts opened a
    /// blob in, once, and no other partition.
    #[test]
    fn the_controller_records_the_victim_partitions_it_opened() {
        let controller = Arc::new(StorageFaultController::new_prefixes(
            vec!["validator-1".to_string()],
            &[],
        ));
        let recorded = controller.clone();
        let _scope = scope(controller);
        deterministic::Runner::default().start(|context| async move {
            let victim = wrap_context(context.child("victim"), "validator-1");
            for (partition, name) in [
                ("validator-1-b", &b"a"[..]),
                ("validator-1-a", b"a"),
                ("validator-1-b", b"b"),
                ("validator-10-a", b"a"),
            ] {
                victim.open(partition, name).await.unwrap();
            }
            assert_eq!(
                recorded.opened_partitions(),
                ["validator-1-a", "validator-1-b"]
            );
        });
    }

    #[test]
    fn a_scope_puts_its_controller_in_force_until_it_drops() {
        assert!(controllers().is_empty());
        let outer = controller(&[]);
        {
            let _outer = scope(outer.clone());
            assert!(victim(VICTIM).is_some_and(|c| Arc::ptr_eq(&c, &outer)));
            assert!(victim("other").is_none());
            let inner = Arc::new(StorageFaultController::new("inner".to_string(), &[]));
            {
                let _inner = scope(inner.clone());
                assert!(victim("inner").is_some());
                assert!(victim(VICTIM).is_none());
            }
            assert!(matches!(&controllers()[..], [c] if Arc::ptr_eq(c, &outer)));
        }
        assert!(controllers().is_empty());
    }

    /// Both policies of the journal replay judge.
    const POLICIES: [JournalFlipPolicy; 2] = [
        JournalFlipPolicy::AllowFlippedPrefix,
        JournalFlipPolicy::RejectNonTailTruncation,
    ];

    fn record(section: u64, offset: u64) -> JournalRecord {
        (section, offset, vec![section as u8, offset as u8])
    }

    /// A journal of three sections: three records, two, and one.
    fn held() -> Vec<JournalRecord> {
        [(0, 0), (0, 8), (0, 16), (1, 0), (1, 8), (2, 0)]
            .into_iter()
            .map(|(section, offset)| record(section, offset))
            .collect()
    }

    /// The records of [`held`] at `indices`.
    fn held_at(indices: &[usize]) -> Vec<JournalRecord> {
        let held = held();
        indices.iter().map(|&i| held[i].clone()).collect()
    }

    fn judge(
        flipped: u64,
        after: Vec<JournalRecord>,
        policy: JournalFlipPolicy,
    ) -> Result<JournalReplay, JournalFlipDivergence> {
        judge_journal_replay(&held(), flipped, Ok::<_, String>(after), policy)
    }

    fn kept(kept: usize, tail: bool) -> Result<JournalReplay, JournalFlipDivergence> {
        Ok(JournalReplay {
            tail,
            held: 6,
            kept: Ok(kept),
        })
    }

    #[test]
    fn a_flipped_blob_names_its_journal_section() {
        let flip = |name: Vec<u8>| Flip {
            name,
            offset: 0,
            mask: 1,
        };
        assert_eq!(flip(7u64.to_be_bytes().to_vec()).journal_section(), Some(7));
        assert_eq!(flip(vec![7]).journal_section(), None);
    }

    #[test]
    fn a_whole_or_a_failed_replay_passes_under_both_policies() {
        for policy in POLICIES {
            for flipped in 0..=2 {
                let tail = flipped == 2;
                assert_eq!(judge(flipped, held(), policy), kept(6, tail), "{policy:?}");
                let failed = judge_journal_replay(&held(), flipped, Err("checksum"), policy);
                assert_eq!(
                    failed,
                    Ok(JournalReplay {
                        tail,
                        held: 6,
                        kept: Err("checksum".into()),
                    }),
                    "{policy:?}"
                );
            }
        }
        let shown = |flipped, replay: Result<Vec<JournalRecord>, &str>| {
            judge_journal_replay(
                &held(),
                flipped,
                replay,
                JournalFlipPolicy::AllowFlippedPrefix,
            )
            .unwrap()
            .to_string()
        };
        assert_eq!(shown(0, Ok(held_at(&[3, 4, 5]))), "kept(3/6) tail=false");
        assert_eq!(shown(2, Err("checksum")), "rejected(checksum) tail=true");
    }

    #[test]
    fn an_out_of_order_replay_diverges_under_both_policies() {
        for policy in POLICIES {
            assert_eq!(judge(0, held(), policy), kept(6, false));
            assert_eq!(
                judge(0, held_at(&[0, 2, 1, 3, 4, 5]), policy),
                Err(JournalFlipDivergence::OutOfOrder {
                    section: 0,
                    offset: 8,
                    previous: (0, 16),
                })
            );
            assert_eq!(
                judge(0, held_at(&[3, 0, 4, 5]), policy),
                Err(JournalFlipDivergence::OutOfOrder {
                    section: 0,
                    offset: 0,
                    previous: (1, 0),
                })
            );
            assert_eq!(
                judge(0, held_at(&[0, 0, 3, 4, 5]), policy),
                Err(JournalFlipDivergence::OutOfOrder {
                    section: 0,
                    offset: 0,
                    previous: (0, 0),
                })
            );
        }
    }

    #[test]
    fn a_loss_in_an_unflipped_section_diverges_under_both_policies() {
        for policy in POLICIES {
            assert_eq!(judge(1, held(), policy), kept(6, false));
            assert_eq!(
                judge(1, held_at(&[0, 1, 3, 4, 5]), policy),
                Err(JournalFlipDivergence::ChangedSection {
                    section: 0,
                    replayed: 2,
                    held: 3,
                })
            );
            assert_eq!(
                judge(1, held_at(&[0, 1, 2, 3, 4]), policy),
                Err(JournalFlipDivergence::ChangedSection {
                    section: 2,
                    replayed: 0,
                    held: 1,
                })
            );
            let mut changed = held();
            changed[5].2 = vec![9];
            assert_eq!(
                judge(1, changed, policy),
                Err(JournalFlipDivergence::ChangedSection {
                    section: 2,
                    replayed: 1,
                    held: 1,
                })
            );
        }
    }

    #[test]
    fn a_gap_inside_the_flipped_section_diverges_under_both_policies() {
        for policy in POLICIES {
            assert_eq!(judge(0, held(), policy), kept(6, false));
            assert_eq!(
                judge(0, held_at(&[0, 2, 3, 4, 5]), policy),
                Err(JournalFlipDivergence::NotAPrefix {
                    section: 0,
                    replayed: 2,
                    held: 3,
                })
            );
            let mut changed = held_at(&[0, 1, 3, 4, 5]);
            changed[1].2 = vec![9];
            assert_eq!(
                judge(0, changed, policy),
                Err(JournalFlipDivergence::NotAPrefix {
                    section: 0,
                    replayed: 2,
                    held: 3,
                })
            );
        }
    }

    #[test]
    fn a_section_that_held_no_record_diverges_under_both_policies() {
        for policy in POLICIES {
            assert_eq!(judge(2, held(), policy), kept(6, true));
            let mut after = held();
            after.push(record(3, 0));
            assert_eq!(
                judge(2, after, policy),
                Err(JournalFlipDivergence::UnheldSection { section: 3 })
            );
        }
    }

    /// A flipped section that a later section follows, truncated to a prefix of what it held (to
    /// nothing for a flip in its first page), passes only under
    /// [`JournalFlipPolicy::AllowFlippedPrefix`]; the last section may replay a prefix under both.
    #[test]
    fn a_truncated_section_before_the_tail_diverges_only_when_non_tail_truncation_is_rejected() {
        let allow = JournalFlipPolicy::AllowFlippedPrefix;
        let reject = JournalFlipPolicy::RejectNonTailTruncation;
        for (flipped, after, kept_in_section, had) in [
            (0, held_at(&[0, 3, 4, 5]), 1, 3),
            (0, held_at(&[3, 4, 5]), 0, 3),
            (1, held_at(&[0, 1, 2, 5]), 0, 2),
        ] {
            assert_eq!(judge(flipped, held(), reject), kept(6, false));
            assert_eq!(
                judge(flipped, after.clone(), allow),
                kept(after.len(), false)
            );
            assert_eq!(
                judge(flipped, after, reject),
                Err(JournalFlipDivergence::TruncatedNonTail {
                    section: flipped,
                    kept: kept_in_section,
                    had,
                })
            );
        }
        for policy in POLICIES {
            assert_eq!(judge(2, held_at(&[0, 1, 2, 3, 4]), policy), kept(5, true));
        }
    }

    /// Under [`JournalFlipPolicy::RejectSyncedTruncation`], a whole replay and a failed replay of
    /// a flipped journal pass, whether the flipped section is the journal's last or not.
    #[test]
    fn a_whole_or_a_failed_replay_passes_when_synced_truncation_is_rejected() {
        let strict = JournalFlipPolicy::RejectSyncedTruncation;
        for flipped in 0..=2 {
            let tail = flipped == 2;
            assert_eq!(judge(flipped, held(), strict), kept(6, tail));
            assert_eq!(
                judge_journal_replay(&held(), flipped, Err("checksum mismatch"), strict),
                Ok(JournalReplay {
                    tail,
                    held: 6,
                    kept: Err("checksum mismatch".into()),
                })
            );
        }
    }

    /// Under [`JournalFlipPolicy::RejectSyncedTruncation`], a flipped section truncated to a
    /// prefix of what it held diverges, whether a later section follows it or it is the
    /// journal's last, where [`JournalFlipPolicy::RejectNonTailTruncation`] accepts it.
    #[test]
    fn a_truncated_flipped_section_diverges_when_synced_truncation_is_rejected() {
        let strict = JournalFlipPolicy::RejectSyncedTruncation;
        let synced =
            |section, kept, had| Err(JournalFlipDivergence::TruncatedSynced { section, kept, had });
        for (flipped, after, kept_in_section, had) in [
            (0, held_at(&[0, 3, 4, 5]), 1, 3),
            (0, held_at(&[3, 4, 5]), 0, 3),
            (1, held_at(&[0, 1, 2, 5]), 0, 2),
        ] {
            assert_eq!(
                judge(flipped, after, strict),
                synced(flipped, kept_in_section, had)
            );
        }
        let tail_only = held_at(&[0, 1, 2, 3, 4]);
        for (after, kept_in_section) in [(held_at(&[0, 1, 2]), 0), (held_at(&[0, 1, 2, 3]), 1)] {
            for policy in POLICIES {
                assert_eq!(
                    judge_journal_replay(&tail_only, 1, Ok::<_, String>(after.clone()), policy),
                    Ok(JournalReplay {
                        tail: true,
                        held: 5,
                        kept: Ok(after.len()),
                    }),
                    "{policy:?}"
                );
            }
            assert_eq!(
                judge_journal_replay(&tail_only, 1, Ok::<_, String>(after), strict),
                synced(1, kept_in_section, 2)
            );
        }
        assert_eq!(judge(2, held_at(&[0, 1, 2, 3, 4]), strict), synced(2, 0, 1));
        assert_eq!(
            synced(1, 0, 2).unwrap_err().to_string(),
            "flipped closed section 1 replays 0 of the 2 synced records it held"
        );
    }

    /// Under [`JournalFlipPolicy::RejectSyncedTruncation`], a replay that changes a record of the
    /// flipped section, loses or changes a record of another section, returns records out of
    /// order, or returns a section that held none diverges as under the other policies.
    #[test]
    fn every_other_divergence_holds_when_synced_truncation_is_rejected() {
        let strict = JournalFlipPolicy::RejectSyncedTruncation;
        let mut changed = held();
        changed[1].2 = vec![9];
        assert_eq!(
            judge(0, changed, strict),
            Err(JournalFlipDivergence::NotAPrefix {
                section: 0,
                replayed: 3,
                held: 3,
            })
        );
        assert_eq!(
            judge(0, held_at(&[0, 2, 3, 4, 5]), strict),
            Err(JournalFlipDivergence::NotAPrefix {
                section: 0,
                replayed: 2,
                held: 3,
            })
        );
        assert_eq!(
            judge(1, held_at(&[0, 1, 2, 3, 4]), strict),
            Err(JournalFlipDivergence::ChangedSection {
                section: 2,
                replayed: 0,
                held: 1,
            })
        );
        assert_eq!(
            judge(0, held_at(&[0, 2, 1, 3, 4, 5]), strict),
            Err(JournalFlipDivergence::OutOfOrder {
                section: 0,
                offset: 8,
                previous: (0, 16),
            })
        );
        let mut after = held();
        after.push(record(3, 0));
        assert_eq!(
            judge(2, after, strict),
            Err(JournalFlipDivergence::UnheldSection { section: 3 })
        );
    }

    fn readback(after: &[JournalRecord]) -> Result<JournalReadback, JournalReadbackDivergence> {
        judge_journal_readback(&held(), after)
    }

    /// A read-back that keeps the ground truth, appends to its newest section and in later
    /// sections, or prunes its oldest sections, passes; an empty ground truth takes any read-back
    /// in order.
    #[test]
    fn a_readback_may_append_and_prune_the_oldest_sections() {
        let mut appended = held();
        appended.extend([record(2, 8), record(3, 0), record(5, 0)]);
        for (after, pruned) in [
            (held(), 0),
            (appended.clone(), 0),
            (held_at(&[3, 4, 5]), 1),
            (appended[3..].to_vec(), 1),
            (appended[5..].to_vec(), 2),
        ] {
            assert_eq!(
                readback(&after),
                Ok(JournalReadback {
                    held: 6,
                    returned: after.len(),
                    pruned,
                })
            );
        }
        for after in [Vec::new(), held()] {
            assert_eq!(
                judge_journal_readback(&[], &after),
                Ok(JournalReadback {
                    held: 0,
                    returned: after.len(),
                    pruned: 0,
                })
            );
        }
    }

    /// A read-back that returns nothing in the newest section the ground truth held or above
    /// diverges: a lost journal, a lost newest section, or every section pruned with nothing
    /// written after them.
    #[test]
    fn a_readback_without_the_newest_section_diverges() {
        assert_eq!(
            readback(&[]),
            Err(JournalReadbackDivergence::LostNewest {
                newest: 2,
                returned: None,
            })
        );
        assert_eq!(
            readback(&held_at(&[0, 1, 2, 3, 4])),
            Err(JournalReadbackDivergence::LostNewest {
                newest: 2,
                returned: Some(1),
            })
        );
    }

    /// A section of the ground truth missing above the oldest section the read-back returns
    /// diverges: pruning drops only the oldest sections.
    #[test]
    fn a_readback_with_a_hole_diverges() {
        assert_eq!(
            readback(&held_at(&[0, 1, 2, 5])),
            Err(JournalReadbackDivergence::Hole {
                section: 1,
                oldest: 0,
            })
        );
    }

    /// A section of the ground truth that returns a changed, moved or missing record diverges,
    /// also when later records follow it; records out of order diverge.
    #[test]
    fn a_readback_that_changes_a_held_record_diverges() {
        let mut changed = held();
        changed[1].2[0] ^= 1;
        let mut moved = held();
        moved[1].1 = 9;
        let mut truncated = held_at(&[0, 3, 4, 5]);
        truncated.insert(1, record(0, 24));
        for (after, returned) in [(changed, 3), (moved, 3), (held_at(&[0, 2, 3, 4, 5]), 2)] {
            assert_eq!(
                readback(&after),
                Err(JournalReadbackDivergence::Changed {
                    section: 0,
                    returned,
                    held: 3,
                })
            );
        }
        assert_eq!(
            readback(&truncated),
            Err(JournalReadbackDivergence::Changed {
                section: 0,
                returned: 2,
                held: 3,
            })
        );
        assert_eq!(
            readback(&held_at(&[0, 2, 1, 3, 4, 5])),
            Err(JournalReadbackDivergence::OutOfOrder {
                section: 0,
                offset: 8,
                previous: (0, 16),
            })
        );
    }

    /// The raw read of a journal returns each record's stored bytes at its section and offset,
    /// whatever type wrote it; a partition without blobs reads as empty.
    #[test]
    fn a_raw_read_returns_the_stored_bytes_of_every_record() {
        deterministic::Runner::default().start(|context| async move {
            let config = JournalConfig {
                partition: "journal".to_string(),
                compression: None,
                codec_config: ((0..=64).into(), ()),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut replay = Journal::<_, Vec<u8>>::init(
                context.child("writer"),
                config.clone(),
                ReadOptions::DONT_CACHE,
            )
            .await
            .expect("an empty journal opens");
            while replay.next().await.is_some() {}
            let mut journal = replay.finish().expect("an empty journal recovers");
            let mut written = Vec::new();
            for (section, item) in [(1, vec![1, 2, 3]), (1, vec![4]), (3, vec![5; 40])] {
                let (appended, offset, _) = journal
                    .append(section, &item)
                    .await
                    .expect("the append succeeds");
                journal = appended;
                written.push((
                    section,
                    offset,
                    commonware_codec::Encode::encode(&item).to_vec(),
                ));
            }
            drop(journal.sync_all().await.expect("the sync succeeds"));
            assert_eq!(
                read_raw_journal(&context, "journal", 0).await.unwrap(),
                written
            );
            assert_eq!(
                read_raw_journal(&context, "missing", 1).await.unwrap(),
                Vec::new()
            );
        });
    }
}
