//! Storage faults of the database-adapter restart, multi-epoch, state-sync and
//! Twins targets: storage I/O errors and a bit flip in closed blobs, on every
//! storage partition of one victim node, on the Twins targets one of the three
//! correct identities.
//!
//! [`StorageIoPlan::draw`] draws a run's plan from its tape through a stream of
//! its own (each byte XOR [`GLUE_STORAGE_IO_TAG`]), so the input's wire layout
//! is unchanged; a [`StorageFaultController`] carries the plan's fault state
//! through the run, and a [`StorageFaultContext`] fails the victim's storage
//! operations while the controller is armed. The victim's storage is every
//! partition named by its prefix `engine-{victim}`, or by that prefix and a
//! dash: the Simplex voter journal, or on the multi-epoch target the voter
//! journal of each epoch's engine, the marshal archives and metadata, the
//! startup plan, the Stateful actor's metadata, and every partition of its
//! database. Scans of its marshal epoch-cache partitions never fail
//! ([`UNFAILED_SCAN_INFIX`]).
//!
//! A plan has one of four modes:
//!
//! - [`StorageIoMode::Off`]: no fault; the run is the one it would be without
//!   the plan.
//! - [`StorageIoMode::IoError`]: from a drawn restart step on, the first of the
//!   victim's operations of a drawn class that its draw at a drawn rate hits
//!   fails. The victim must stop on it within [`STOP_WINDOW`] of the moment
//!   the failure reaches its code ([`StorageFaults`]); the driver restarts it
//!   on its durable storage.
//! - [`StorageIoMode::Bitflip`]: at the victim's first crash from a drawn step
//!   on, the drawn bit select picks what flips ([`flip_selected`]). Bit select
//!   `0` or `2` flips one bit in a non-final page of one of its closed blobs
//!   of more than one page, outside its metadata stores and Marshal's
//!   finalized-block archive ([`flip_closed_blob`]). Bit select `1` or `3`
//!   flips one bit in each of the two copies of one of its metadata stores
//!   whose copies both hold at least a version and a checksum
//!   ([`flip_both_metadata_copies`]), or, when it has no such store, one bit
//!   of such a closed blob. When it has nothing the flip may land in, nothing
//!   flips: the plan is spent, and the victim restarts with no panic excused
//!   and stays watched under I16. The flip changes bytes that are durable
//!   after the crash, a fault beyond the durability contract of [`Blob`]: it
//!   tests that the victim stops on the corruption its stack reports and that
//!   the other nodes go on without it, not that synced bytes survive. A
//!   victim whose voter journal flipped stays down, and a read of the journal
//!   must fail or return the records it held before the flip as its recovery
//!   may ([`flip_judged`]); any other victim restarts, and must stop on the
//!   flipped blob or keep state the checks accept.
//! - [`StorageIoMode::IoErrorOnRestart`]: at the victim's first restart from a
//!   drawn step on, the driver runs three incarnations on its storage. It reads
//!   each of the crashed victim's voter journals as its ground truth
//!   ([`read_raw_journal`]), then restarts the victim with the first of its
//!   opens, reads and scans that its draw at a drawn rate hits failing: the
//!   victim must stop if one failed, and the driver crashes it at the end of
//!   the stop window either way. A read of a journal after that crash must
//!   fail, and the victim then stays down, or keep its ground truth as
//!   [`judge_journal_readback`] allows; the driver then restarts the victim
//!   without faults.
//!
//! # Victim tasks and panics
//!
//! The engine stops on a storage failure by panicking in one of its tasks, so
//! a run with an armed plan runs its runtime with caught panics. A fuzz
//! binary's panic hook aborts before any unwinding, so [`scope`] installs,
//! once per process, a hook in front of it. Every task spawned through the
//! victim's [`StorageFaultContext`] is a victim task, and an injected failure
//! is delivered to the poll of the victim task that receives it and to the
//! victim's current incarnation; a swallowed failure is not delivered. The
//! hook lets a panic unwind into the runtime when it comes from the victim
//! poll that received an injected failure. One task's failure can stop the
//! victim through another task or a later poll, so the hook also lets a
//! victim task's panic unwind when its message carries the exact error of a
//! failure delivered to its incarnation, and, once the victim runs on a
//! flipped blob ([`StorageFaultController::set_replay`]), when it holds one of
//! the [`CORRUPTION_ERRORS`] or is one of the [`CORRUPTION_STOPS`]. A victim
//! task that joins another stops when that one panicked, so once the hook let
//! a panic of the victim's current incarnation unwind, it also lets one of
//! the [`JOIN_STOPS`] unwind. A failed [`Blob::start_sync`] or
//! [`Blob::start_read_many`] delivers its failure when its handle is awaited.
//! Every other panic, such as a failed assertion of a victim task, goes to the
//! previous hook, which in a fuzz binary aborts; [`take_stray_panic`] reports
//! it to a driver whose previous hook returns. Outside a [`scope`] the hook
//! only forwards.
//!
//! # The engine's storage stack
//!
//! [`wrap`] puts [`StorageFaultContext`] outermost, over the suspended syncs of
//! [`super::yielding_sync`]. Each storage call of the engine is faulted once,
//! before it reaches the suspension: a failed write, including the durability
//! pass of a synced write, writes nothing, and a failed sync fails before its
//! suspension. Without a controller in force for the node, every call
//! forwards ([`passthrough`]).

use super::{
    IO_BUFFER_SIZE, NUM_IDENTITIES, PAGE_CACHE_SIZE, PAGE_SIZE, Scheme,
    app::Block,
    backend::Backend,
    invariants::EngineObservations,
    marshal::Marshal,
    runner::{
        self, Cluster, CorrectEngine, DELAY_MS_PER_HEIGHT, MAX_RESTART_DOWNTIME, MAX_RESTART_WAIT,
        REPORT_ENV, RestartEvent, draw_downtime, wait_for_progress,
    },
    stack::ElectorConfig,
    yielding_sync::{self, YieldingSyncContext},
};
use bytes::BufMut;
use commonware_codec::{
    Buf as CodecBuf, Encode as _, EncodeSize, Error as CodecError, Read as CodecRead,
    Write as CodecWrite,
};
use commonware_consensus::simplex::{
    marshal::{ancestry::BlockProvider, core::Mailbox as MarshalMailbox},
    types::Artifact,
};
use commonware_cryptography::{Digest as DigestTrait, certificate::Verifier as _};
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
    segmented::variable::{Config as JournalConfig, Journal, Recovery},
};
use commonware_utils::{
    FuzzRng,
    sync::{Mutex, Once},
};
use rand::{RngExt as _, TryCryptoRng, TryRng};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fmt,
    future::Future,
    io,
    num::NonZeroU16,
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

/// Mixed into every byte of the stream a plan and its controller's draws come
/// from, so that stream, the runtime's seed, and other tagged streams do not
/// read the same bytes alike.
pub(crate) const GLUE_STORAGE_IO_TAG: u8 = 0x5d;

/// The failure rates a plan picks from, in percent.
pub(crate) const RATES: [u8; 8] = [5, 10, 20, 35, 50, 75, 100, 100];

/// How many executor turns [`flip_closed_blob`] waits, one at a time, for an
/// aborted task to release a blob.
const RELEASE_PASSES: u32 = 64;

/// A set of storage operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ops(u8);

impl Ops {
    /// No operation.
    pub(crate) const NONE: Self = Self(0);
    /// [`Storage::open_versioned`].
    pub(crate) const OPEN: Self = Self(1 << 0);
    /// [`Blob::read_at`] (also through [`Blob::read_many`]), [`Blob::read_at_buf`]
    /// and [`Blob::start_read_many`].
    pub(crate) const READ: Self = Self(1 << 1);
    /// [`Blob::write_at`].
    pub(crate) const WRITE: Self = Self(1 << 2);
    /// [`Blob::sync`], [`Blob::start_sync`] and [`Blob::write_at`] with
    /// [`WriteOptions::SYNC`].
    pub(crate) const SYNC: Self = Self(1 << 3);
    /// [`Blob::resize`].
    pub(crate) const RESIZE: Self = Self(1 << 4);
    /// [`Storage::remove`], also each removal of [`Storage::start_remove_many`],
    /// which removes at once rather than when its handle is awaited.
    pub(crate) const REMOVE: Self = Self(1 << 5);
    /// [`Storage::scan`].
    pub(crate) const SCAN: Self = Self(1 << 6);
    /// Every operation.
    pub(crate) const ALL: Self = Self(0x7f);

    /// The operations of both sets.
    pub(crate) const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every operation of `other` is in the set.
    pub(crate) const fn contains(self, other: Self) -> bool {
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

/// The operations joined by `+` in declaration order, `all` for every one and
/// `none` for the empty set.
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
pub(crate) const OP_CLASSES: [Ops; 8] = [
    Ops::READ,
    Ops::SYNC,
    Ops::WRITE,
    Ops::READ.union(Ops::SYNC),
    Ops::RESIZE.union(Ops::REMOVE),
    Ops::OPEN.union(Ops::SCAN),
    Ops::READ.union(Ops::WRITE).union(Ops::SYNC),
    Ops::ALL,
];

/// The operations [`StorageIoMode::IoErrorOnRestart`] fails: what a restart's
/// replay does.
pub(crate) const RESTART_OPS: Ops = Ops::OPEN.union(Ops::READ).union(Ops::SCAN);

/// The infix of the marshal's epoch-cache partitions, whose scans never fail.
/// At its start the marshal takes a scan error on one of them for a present
/// partition and goes on, so a failed scan there would not stop the engine.
const UNFAILED_SCAN_INFIX: &str = "-cache-cache-";

/// What a plan does to the victim's storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StorageIoMode {
    /// No fault: mode selector `0..=3`.
    Off,
    /// I/O errors from the trigger step on: mode selector `4..=5`.
    IoError,
    /// A bit flip in closed blobs at a crash: mode selector `6`.
    Bitflip,
    /// I/O errors during a restart: mode selector `7`.
    IoErrorOnRestart,
}

/// The storage faults of a run (see the module documentation). The default
/// plan is [`StorageIoPlan::OFF`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StorageIoPlan {
    /// What the plan does.
    pub(crate) mode: StorageIoMode,
    /// The operations that fail.
    pub(crate) ops: Ops,
    /// The failure rate of each of them, in percent.
    pub(crate) rate: u8,
    /// Which identity is the victim ([`Self::victim`]).
    pub(crate) victim_select: u8,
    /// The first restart step the plan acts at.
    pub(crate) trigger_step: u8,
    /// The bit select of a flip: the bit it toggles in each byte it flips, and
    /// what it flips ([`flip_selected`]).
    pub(crate) bit: u8,
}

impl Default for StorageIoPlan {
    fn default() -> Self {
        Self::OFF
    }
}

impl StorageIoPlan {
    /// The plan of [`StorageIoMode::Off`].
    pub(crate) const OFF: Self = Self {
        mode: StorageIoMode::Off,
        ops: Ops::NONE,
        rate: 0,
        victim_select: 0,
        trigger_step: 0,
        bit: 0,
    };

    /// Whether the plan is the default one: no fault.
    pub(crate) fn is_mild(&self) -> bool {
        *self == Self::OFF
    }

    /// Draws the plan of a run from its `tape`: the first two bytes of the
    /// tape's tagged stream ([`Self::from_bytes`]). The empty tape draws
    /// [`Self::OFF`].
    pub(crate) fn draw(tape: &[u8]) -> Self {
        if tape.is_empty() {
            return Self::OFF;
        }
        Self::from_bytes(plan_bytes(&mut stream(tape)))
    }

    /// The plan two bytes select:
    ///
    /// ```text
    /// Byte 0: [ mode (3b: 0..2) | op class (3b: 3..5) | victim select (2b: 6..7) ]
    /// Byte 1: [ rate (3b: 0..2) | trigger step (3b: 3..5) | bit select (2b: 6..7) ]
    /// ```
    ///
    /// The mode selector picks [`StorageIoMode`]: `0..=3` off, `4..=5` I/O
    /// errors, `6` bit flip, `7` I/O errors on restart. The op class indexes
    /// [`OP_CLASSES`] and the rate [`RATES`]. An I/O error plan uses the op
    /// class and the rate, a restart plan [`RESTART_OPS`] and the rate, and a
    /// bit flip plan the bit select. An off plan ignores every other field.
    pub(crate) const fn from_bytes(bytes: [u8; 2]) -> Self {
        let [first, second] = bytes;
        let rate = RATES[(second & 0x07) as usize];
        let victim_select = first >> 6;
        let trigger_step = (second >> 3) & 0x07;
        let mode = match first & 0x07 {
            0..=3 => return Self::OFF,
            4 | 5 => StorageIoMode::IoError,
            6 => StorageIoMode::Bitflip,
            _ => StorageIoMode::IoErrorOnRestart,
        };
        let (ops, rate, bit) = match mode {
            StorageIoMode::Off => return Self::OFF,
            StorageIoMode::IoError => (OP_CLASSES[((first >> 3) & 0x07) as usize], rate, 0),
            StorageIoMode::Bitflip => (Ops::NONE, 0, second >> 6),
            StorageIoMode::IoErrorOnRestart => (RESTART_OPS, rate, 0),
        };
        Self {
            mode,
            ops,
            rate,
            victim_select,
            trigger_step,
            bit,
        }
    }

    /// The index of the victim among the four identities.
    pub(crate) const fn victim(&self) -> usize {
        self.victim_select as usize % NUM_IDENTITIES as usize
    }
}

/// The storage fault vector, without spaces: `storage_io=default`,
/// `storage_io=io[ops=read+sync,rate=20%,victim=2,step=3]`,
/// `storage_io=bitflip[victim=1,step=2,bit=3]` or
/// `storage_io=restart_io[rate=50%,victim=0,step=1]`.
impl fmt::Display for StorageIoPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            ops,
            rate,
            trigger_step: step,
            bit,
            ..
        } = *self;
        let victim = self.victim();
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

/// The tagged stream of `tape`.
fn stream(tape: &[u8]) -> FuzzRng {
    FuzzRng::new(tape.iter().map(|byte| byte ^ GLUE_STORAGE_IO_TAG).collect())
}

/// The plan's two bytes, the first of `stream`.
fn plan_bytes(stream: &mut FuzzRng) -> [u8; 2] {
    let mut bytes = [0u8; 2];
    stream.fill(&mut bytes[..]);
    bytes
}

/// The fault state of one run: the victim's partition prefix, whether and how
/// its operations fail, the stream the failures are drawn from, and what was
/// injected into the victim's current incarnation.
pub(crate) struct StorageFaultController {
    prefix: String,
    armed: AtomicBool,
    ops: AtomicU8,
    rate: AtomicU8,
    rng: Mutex<FuzzRng>,
    once: AtomicBool,
    swallow: AtomicBool,
    swallow_next: AtomicBool,
    replay: AtomicBool,
    carried: Mutex<Vec<String>>,
    injected: AtomicUsize,
    injected_total: AtomicUsize,
    observed: AtomicUsize,
    first_observed: Mutex<Option<SystemTime>>,
    clock: Mutex<Option<deterministic::Context>>,
    failed_ops: AtomicU8,
    accepted_panics: AtomicUsize,
    first_accepted: Mutex<Option<SystemTime>>,
    #[cfg(test)]
    partitions: Mutex<std::collections::BTreeSet<String>>,
}

impl StorageFaultController {
    /// A disarmed controller for the node whose partitions start with
    /// `prefix`, whose draws continue the tagged stream of `tape` after the
    /// plan's two bytes ([`StorageIoPlan::draw`]), so they draw nothing from
    /// the runtime's stream.
    pub(crate) fn new(prefix: String, tape: &[u8]) -> Self {
        let mut rng = stream(tape);
        plan_bytes(&mut rng);
        Self {
            prefix,
            armed: AtomicBool::new(false),
            ops: AtomicU8::new(0),
            rate: AtomicU8::new(0),
            rng: Mutex::new(rng),
            once: AtomicBool::new(false),
            swallow: AtomicBool::new(false),
            swallow_next: AtomicBool::new(false),
            replay: AtomicBool::new(false),
            carried: Mutex::new(Vec::new()),
            injected: AtomicUsize::new(0),
            injected_total: AtomicUsize::new(0),
            observed: AtomicUsize::new(0),
            first_observed: Mutex::new(None),
            clock: Mutex::new(None),
            failed_ops: AtomicU8::new(0),
            accepted_panics: AtomicUsize::new(0),
            first_accepted: Mutex::new(None),
            #[cfg(test)]
            partitions: Mutex::new(std::collections::BTreeSet::new()),
        }
    }

    /// The victim's partition prefix.
    pub(crate) fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Whether `partition` belongs to the victim: it is the prefix, or the
    /// prefix followed by a dash.
    pub(crate) fn matches(&self, partition: &str) -> bool {
        partition
            .strip_prefix(self.prefix.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
    }

    /// Fails each of the victim's operations in `ops` at `rate` percent from
    /// now on.
    #[cfg(test)]
    pub(crate) fn arm(&self, ops: Ops, rate: u8) {
        self.once.store(false, Ordering::Relaxed);
        self.arm_ops(ops, rate);
    }

    /// Fails the first of the victim's operations in `ops` that its draw at
    /// `rate` percent hits, then disarms: a victim that swallows or retries
    /// that failure meets no other.
    pub(crate) fn arm_once(&self, ops: Ops, rate: u8) {
        self.once.store(true, Ordering::Relaxed);
        self.arm_ops(ops, rate);
    }

    fn arm_ops(&self, ops: Ops, rate: u8) {
        self.ops.store(ops.0, Ordering::Relaxed);
        self.rate.store(rate, Ordering::Relaxed);
        // Release pairs with the Acquire of `is_armed`, so an armed reader sees
        // `ops` and `rate`.
        self.armed.store(true, Ordering::Release);
    }

    /// Fails no operation from now on.
    pub(crate) fn disarm(&self) {
        self.armed.store(false, Ordering::Relaxed);
    }

    /// While `swallow` is set, a failure the controller draws is counted as
    /// injected and the operation goes on as if it had not failed: a planted
    /// control of the checks that an injected failure stops the victim.
    pub(crate) fn set_swallow(&self, swallow: bool) {
        self.swallow.store(swallow, Ordering::Relaxed);
    }

    /// Swallows the next failure the controller draws, as [`Self::set_swallow`]
    /// does, and no other: a planted control of the one-shot arming of
    /// [`Self::arm_once`].
    #[cfg(test)]
    pub(crate) fn swallow_next(&self) {
        self.swallow_next.store(true, Ordering::Relaxed);
    }

    /// While `replay` is set, the hook of [`scope`] lets the panic of any
    /// victim task unwind that holds one of the [`CORRUPTION_ERRORS`] or is
    /// one of the [`CORRUPTION_STOPS`]: the victim replays a blob whose bit
    /// flipped, and a read of it may fail anywhere. A victim panic with
    /// another message stays stray.
    pub(crate) fn set_replay(&self, replay: bool) {
        self.replay.store(replay, Ordering::Relaxed);
    }

    /// Whether the victim replays a flipped blob ([`Self::set_replay`]).
    #[cfg(test)]
    fn replays(&self) -> bool {
        self.replay.load(Ordering::Relaxed)
    }

    /// Whether a failure was delivered to the victim's current incarnation.
    #[cfg(test)]
    fn delivered(&self) -> bool {
        !self.carried.lock().is_empty()
    }

    /// Whether `message` carries the exact error of a failure delivered to
    /// the victim's current incarnation, not followed by more of a partition
    /// name.
    fn carries_delivered(&self, message: &str) -> bool {
        let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        self.carried.lock().iter().any(|error| {
            message
                .match_indices(error.as_str())
                .any(|(at, _)| !message[at + error.len()..].starts_with(is_name))
        })
    }

    /// Whether the panic with `message` of a victim task whose poll received
    /// no injected failure is a stop the hook lets unwind: when it carries
    /// the exact error of a failure delivered to the victim's current
    /// incarnation, while the victim replays a flipped blob, when it holds
    /// one of the [`CORRUPTION_ERRORS`] or is one of the
    /// [`CORRUPTION_STOPS`], and, once the hook let a panic of the current
    /// incarnation unwind, when it is one of the [`JOIN_STOPS`].
    fn accepts_later_stop(&self, message: Option<&str>) -> bool {
        message.is_some_and(|message| {
            self.carries_delivered(message)
                || (self.replay.load(Ordering::Relaxed) && holds_corruption(message))
                || (self.accepted_panics.load(Ordering::Relaxed) > 0
                    && JOIN_STOPS.contains(&message))
        })
    }

    /// Whether operations can fail now.
    pub(crate) fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    /// The failures injected into the victim's current incarnation: since the
    /// controller was made or last began an incarnation
    /// ([`Self::begin_incarnation`]). A swallowed failure counts too.
    pub(crate) fn injected(&self) -> usize {
        self.injected.load(Ordering::Relaxed)
    }

    /// The failures injected over the whole run.
    pub(crate) fn injected_total(&self) -> usize {
        self.injected_total.load(Ordering::Relaxed)
    }

    /// Times what reaches the victim from now on by `context`'s clock
    /// ([`Self::first_observed`], [`Self::first_accepted`]), until
    /// [`Self::clear_clock`].
    pub(crate) fn set_clock(&self, context: &deterministic::Context) {
        *self.clock.lock() = Some(context.child("storage_io_clock"));
    }

    /// Drops the clock of [`Self::set_clock`], whose context must not outlive
    /// its runtime.
    fn clear_clock(&self) {
        self.clock.lock().take();
    }

    /// The current time by the clock of [`Self::set_clock`], if it is set.
    fn now(&self) -> Option<SystemTime> {
        self.clock.lock().as_ref().map(Clock::current)
    }

    /// The failures injected into the victim's current incarnation that
    /// reached its code: delivered errors and swallowed draws. A failed
    /// [`Blob::start_sync`] draws when it starts but reaches its caller only
    /// when its handle is first polled, so a handle no code polls counts in
    /// [`Self::injected`] and not here.
    pub(crate) fn observed(&self) -> usize {
        self.observed.load(Ordering::Relaxed)
    }

    /// When the first failure of [`Self::observed`] reached the victim's
    /// code; `None` before one did, or without a clock.
    pub(crate) fn first_observed(&self) -> Option<SystemTime> {
        *self.first_observed.lock()
    }

    /// When the hook accepted the first panic of
    /// [`Self::accepted_panics`]; `None` before it did, or without a clock.
    pub(crate) fn first_accepted(&self) -> Option<SystemTime> {
        *self.first_accepted.lock()
    }

    /// Counts a failure that reached the victim's code, and times the first
    /// one of the incarnation.
    fn observe(&self) {
        self.observed.fetch_add(1, Ordering::Relaxed);
        if self.first_observed.lock().is_some() {
            return;
        }
        let now = self.now();
        *self.first_observed.lock() = now;
    }

    /// Counts a panic the hook accepted, and times the first one of the
    /// incarnation.
    fn accept(&self) {
        self.accepted_panics.fetch_add(1, Ordering::Relaxed);
        if self.first_accepted.lock().is_some() {
            return;
        }
        let now = self.now();
        *self.first_accepted.lock() = now;
    }

    /// The operations that failed in the victim's current incarnation.
    pub(crate) fn failed_ops(&self) -> Ops {
        Ops(self.failed_ops.load(Ordering::Relaxed))
    }

    /// The panics of victim tasks the [`scope`] hook let unwind into the
    /// runtime in the victim's current incarnation.
    pub(crate) fn accepted_panics(&self) -> usize {
        self.accepted_panics.load(Ordering::Relaxed)
    }

    /// Every partition the victim's contexts opened, scanned or removed a blob
    /// of, in order.
    #[cfg(test)]
    pub(crate) fn partitions(&self) -> Vec<String> {
        self.partitions.lock().iter().cloned().collect()
    }

    /// Forgets what the victim's previous incarnation received: its injected
    /// and observed failures and the errors delivered, the operations they
    /// failed, and its accepted panics. A driver calls it whenever the
    /// victim's engine is crashed or about to be built again, so no failure of
    /// one incarnation excuses a panic or a return of the next.
    pub(crate) fn begin_incarnation(&self) {
        self.carried.lock().clear();
        self.injected.store(0, Ordering::Relaxed);
        self.observed.store(0, Ordering::Relaxed);
        *self.first_observed.lock() = None;
        self.failed_ops.store(0, Ordering::Relaxed);
        self.accepted_panics.store(0, Ordering::Relaxed);
        *self.first_accepted.lock() = None;
    }

    /// A draw below `bound` from the controller's stream; zero for a zero
    /// bound.
    pub(crate) fn draw(&self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        self.rng.lock().random_range(0..bound)
    }

    /// The failure of `op` on `partition`, delivered to the poll running now
    /// (see [`Self::deliver`]).
    fn inject(&self, partition: &str, op: Ops) -> Result<(), Error> {
        match self.draw_failure(partition, op) {
            Some(error) => Err(self.deliver(error)),
            None => Ok(()),
        }
    }

    /// The failure of `op` on `partition`, when the controller is armed for it
    /// and its draw at the armed rate hits; counted, and `None` when it is
    /// swallowed, which counts it as observed at once. Draws only for an armed
    /// operation on a victim partition, and never for a scan of an epoch-cache
    /// partition ([`UNFAILED_SCAN_INFIX`]).
    fn draw_failure(&self, partition: &str, op: Ops) -> Option<Error> {
        if !self.is_armed()
            || !self.matches(partition)
            || !Ops(self.ops.load(Ordering::Relaxed)).contains(op)
            || (op == Ops::SCAN && partition.contains(UNFAILED_SCAN_INFIX))
        {
            return None;
        }
        #[cfg(test)]
        if !seams::may_fail(partition) {
            return None;
        }
        let rate = u64::from(self.rate.load(Ordering::Relaxed));
        if self.draw(100) >= rate {
            return None;
        }
        // A one-shot plan takes its shot by disarming; a concurrent draw that
        // hit too finds it taken.
        if self.once.load(Ordering::Relaxed) && !self.armed.swap(false, Ordering::AcqRel) {
            return None;
        }
        self.injected.fetch_add(1, Ordering::Relaxed);
        self.injected_total.fetch_add(1, Ordering::Relaxed);
        self.failed_ops.fetch_or(op.0, Ordering::Relaxed);
        if self.swallow.load(Ordering::Relaxed) || self.swallow_next.swap(false, Ordering::Relaxed)
        {
            self.observe();
            return None;
        }
        Some(Error::Io(Arc::new(io::Error::other(format!(
            "storage_io: injected {op} failure on {partition}"
        )))))
    }

    /// The handle of a started sync of `partition` whose failure the
    /// controller draws now ([`Self::draw_failure`]); it delivers the failure
    /// when it is first polled. `None` when nothing fails. A handle dropped
    /// unpolled delivers nothing, as one still parked: the plan does not tell
    /// them apart, and both count as never delivered.
    fn failed_start_sync(self: &Arc<Self>, partition: &str) -> Option<Handle<()>> {
        let error = self.draw_failure(partition, Ops::SYNC)?;
        let controller = self.clone();
        Some(Handle::from_future(async move {
            Err(controller.deliver(error))
        }))
    }

    /// Delivers `error` to the victim's current incarnation and to the victim
    /// poll running on this thread, if any, counts it as observed, and returns
    /// it: from then on the hook accepts a panic of any victim task of the
    /// incarnation that carries it.
    fn deliver(&self, error: Error) -> Error {
        self.observe();
        if let Error::Io(io) = &error {
            self.carried.lock().push(io.to_string());
        }
        VICTIM_POLL.with(|poll| {
            if poll.get().is_some() {
                poll.set(Some(true));
            }
        });
        error
    }

    /// Records that the victim's contexts used `partition`.
    #[cfg(test)]
    fn record(&self, partition: &str) {
        let mut partitions = self.partitions.lock();
        if !partitions.contains(partition) {
            partitions.insert(partition.to_string());
        }
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<StorageFaultController>>> = const { RefCell::new(None) };
    static VICTIM_POLL: Cell<Option<bool>> = const { Cell::new(None) };
    static STRAY: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// The controller of the [`scope`] in force on this thread, if any.
pub(crate) fn current() -> Option<Arc<StorageFaultController>> {
    CURRENT.with(|current| current.borrow().clone())
}

/// The controller of the [`scope`] in force on this thread when `prefix` is
/// its victim's partition prefix.
pub(crate) fn victim(prefix: &str) -> Option<Arc<StorageFaultController>> {
    current().filter(|controller| controller.prefix == prefix)
}

/// The storage stack of the part of the node whose partitions start with
/// `prefix`, over `context`: [`StorageFaultContext`], with the controller of
/// the [`scope`] in force when `prefix` is its victim's, over
/// [`YieldingSyncContext`] with the suspension turns in force
/// ([`yielding_sync::turns`]). See the module documentation.
pub(crate) fn wrap(
    context: deterministic::Context,
    prefix: &str,
) -> StorageFaultContext<YieldingSyncContext<deterministic::Context>> {
    StorageFaultContext::new(
        YieldingSyncContext::new(context, yielding_sync::turns()),
        victim(prefix),
    )
}

/// A [`StorageFaultContext`] over `inner` without a controller: every call
/// forwards.
pub(crate) const fn passthrough<E>(inner: E) -> StorageFaultContext<E> {
    StorageFaultContext::new(inner, None)
}

/// A task context of the node whose partitions start with `prefix`: tasks it
/// spawns are victim tasks when `prefix` is the victim's of the [`scope`] in
/// force, so a storage failure such a task receives through a victim blob
/// lets it stop.
pub(crate) fn task(
    context: deterministic::Context,
    prefix: &str,
) -> StorageFaultContext<deterministic::Context> {
    StorageFaultContext::new(context, victim(prefix))
}

/// The context of the database resolver of the node whose partitions start
/// with `prefix`: a [`task`] context. In tests, a planted seam makes its own
/// task meet a failure of the victim's storage (`seams::resolver_task`).
pub(crate) fn resolver(
    context: deterministic::Context,
    prefix: &str,
) -> StorageFaultContext<deterministic::Context> {
    #[cfg_attr(not(test), allow(unused_mut))]
    let mut context = task(context, prefix);
    #[cfg(test)]
    {
        context.resolver = seams::resolver_plant();
    }
    context
}

/// Spawns `f` on `context` as the root task of the node whose partitions start
/// with `prefix`: a victim task when `prefix` is the victim's of the [`scope`]
/// in force, so what the root does with the node's storage stops it on a
/// failure too. `f` receives the unwrapped context.
pub(crate) fn spawn_root<F, Fut, T>(
    context: deterministic::Context,
    prefix: &str,
    f: F,
) -> Handle<T>
where
    F: FnOnce(deterministic::Context) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    task(context, prefix).spawn(move |context| f(context.inner))
}

/// The first panic since the [`scope`] began that the hook did not let unwind,
/// with its message; taking it clears it.
pub(crate) fn take_stray_panic() -> Option<String> {
    STRAY.with(|stray| stray.borrow_mut().take())
}

/// Puts `controller` in force on this thread until the returned guard drops,
/// and installs the panic hook of the module documentation if this process has
/// none yet. The guard restores the previous controller, also when the thread
/// unwinds.
#[must_use = "the controller is in force until the guard drops"]
pub(crate) fn scope(controller: Arc<StorageFaultController>) -> Scope {
    install_hook();
    STRAY.with(|stray| stray.borrow_mut().take());
    let previous = CURRENT.with(|current| current.borrow_mut().replace(controller));
    Scope { previous }
}

/// Guard of [`scope`]: restores the previous controller on drop.
pub(crate) struct Scope {
    previous: Option<Arc<StorageFaultController>>,
}

impl Drop for Scope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CURRENT.with(|current| *current.borrow_mut() = previous);
    }
}

/// The errors that the victim's stack reports when it reads a blob a flip
/// corrupted, each as an exact fragment of how the stack renders it: a
/// journal's checksum mismatch, a journal's corruption, a failed page
/// checksum, an archive record that fails its check, a variable journal whose
/// offsets and data disagree, a database or Merkle structure that fails a
/// consistency check, and a metadata store whose two copies both fail
/// validation, each displayed and debug-formatted, and a database that
/// recovers to another target than the one it synced, debug-formatted.
/// While the victim replays a flipped blob, a panic of its tasks is a stop
/// when it holds one of them.
pub(crate) const CORRUPTION_ERRORS: &[&str] = &[
    "checksum mismatch: expected=",
    "Journal(ChecksumMismatch(",
    "corruption detected: ",
    "Journal(Corruption(",
    "invalid or missing checksum",
    "Runtime(InvalidChecksum)",
    "TargetMismatch { expected: ",
    "record corrupted",
    "RecordCorrupted",
    "offset/data layout mismatch in section ",
    "OffsetDataMismatch { ",
    "data corrupted: ",
    "DataCorrupted(",
    "corruption: both metadata copies failed validation",
    "Corruption(\"both metadata copies failed validation\")",
];

/// The whole panic messages of Marshal's epoch cache that fails to initialize
/// one of its archives, a site that drops the storage error: while the victim
/// replays a flipped blob, a panic of its tasks is a stop when it equals one
/// of them.
pub(crate) const CORRUPTION_STOPS: &[&str] = &[
    "failed to initialize verified archive",
    "failed to initialize notarized archive",
    "failed to initialize certified archive",
    "failed to initialize notarizations archive",
    "failed to initialize finalizations archive",
];

/// The whole panic messages of a task that joins another and stops when that
/// one panicked, a site that drops the other task's message: the stateful
/// application's start, which joins its state sync task.
pub(crate) const JOIN_STOPS: &[&str] = &["state sync task must exit without panicking"];

/// Whether `message` holds one of the [`CORRUPTION_ERRORS`] or is one of the
/// [`CORRUPTION_STOPS`].
fn holds_corruption(message: &str) -> bool {
    CORRUPTION_ERRORS
        .iter()
        .any(|error| message.contains(error))
        || CORRUPTION_STOPS.contains(&message)
}

/// The message of a panic, when its payload is a string.
fn panic_message<'a>(info: &'a panic::PanicHookInfo<'_>) -> Option<&'a str> {
    let payload = info.payload();
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
}

/// Installs, once per process, the hook in front of the one in force (see the
/// module documentation).
fn install_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let controller = CURRENT
                .try_with(|current| current.try_borrow().ok().and_then(|c| c.clone()))
                .ok()
                .flatten();
            let Some(controller) = controller else {
                return previous(info);
            };
            // A failure one victim task receives can stop the victim through
            // another, or through the same task in a later poll.
            let accepted = match VICTIM_POLL.try_with(Cell::get).ok().flatten() {
                Some(received) => received || controller.accepts_later_stop(panic_message(info)),
                None => false,
            };
            if accepted {
                controller.accept();
                if std::env::var_os(REPORT_ENV).is_some() {
                    eprintln!("storage_io: victim stopped on a storage failure: {info}");
                }
                return;
            }
            let _ = STRAY.try_with(|stray| {
                if let Ok(mut stray) = stray.try_borrow_mut() {
                    stray.get_or_insert_with(|| info.to_string());
                }
            });
            previous(info);
        }));
    });
}

/// Marks this thread as running a victim poll that has received no injected
/// failure yet, until dropped; restores the previous mark, also when the poll
/// unwinds.
struct VictimPoll {
    previous: Option<bool>,
}

impl VictimPoll {
    fn enter() -> Self {
        Self {
            previous: VICTIM_POLL.with(|poll| poll.replace(Some(false))),
        }
    }
}

impl Drop for VictimPoll {
    fn drop(&mut self) {
        VICTIM_POLL.with(|poll| poll.set(self.previous));
    }
}

/// A task spawned through a victim's [`StorageFaultContext`]: each poll runs
/// under [`VictimPoll`].
struct VictimTask<F> {
    inner: Pin<Box<F>>,
}

impl<F: Future> Future for VictimTask<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let _poll = VictimPoll::enter();
        self.inner.as_mut().poll(cx)
    }
}

/// Context wrapper of the victim node: with a controller, its armed operations
/// on the victim's partitions fail before they reach the wrapped storage, and
/// the tasks it spawns are victim tasks (see the module documentation).
/// Without one every call forwards.
#[derive(Clone)]
pub(crate) struct StorageFaultContext<E> {
    inner: E,
    controller: Option<Arc<StorageFaultController>>,
    /// The planted fault the next task spawned through this context, and not
    /// through its children, meets ([`seams::resolver_task`]).
    #[cfg(test)]
    resolver: Option<seams::Plant>,
}

impl<E> StorageFaultContext<E> {
    /// Wraps `inner`; give `controller` only to the victim's contexts.
    pub(crate) const fn new(inner: E, controller: Option<Arc<StorageFaultController>>) -> Self {
        Self {
            inner,
            controller,
            #[cfg(test)]
            resolver: None,
        }
    }

    fn fault(&self, partition: &str, op: Ops) -> Result<(), Error> {
        match &self.controller {
            Some(controller) => {
                #[cfg(test)]
                controller.record(partition);
                controller.inject(partition, op)
            }
            None => Ok(()),
        }
    }
}

impl<E: Supervisor> Supervisor for StorageFaultContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self::new(self.inner.child(label), self.controller.clone())
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            ..self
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
            return self.inner.spawn(move |inner| f(Self::new(inner, None)));
        };
        #[cfg(test)]
        if let Some(plant) = self.resolver {
            return self.inner.spawn(move |inner| VictimTask {
                inner: Box::pin(async move {
                    let context = Self::new(inner, Some(controller));
                    seams::resolver_task(plant, context, f).await
                }),
            });
        }
        self.inner.spawn(move |inner| VictimTask {
            inner: Box::pin(f(Self::new(inner, Some(controller)))),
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
        let (inner, len, version) = self.inner.open_versioned(partition, name, versions).await?;
        let fault = self
            .controller
            .clone()
            .filter(|controller| controller.matches(partition))
            .map(|controller| (controller, Arc::from(partition)));
        Ok((StorageFaultBlob { inner, fault }, len, version))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.fault(partition, Ops::REMOVE)?;
        self.inner.remove(partition, name).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.fault(partition, Ops::SCAN)?;
        self.inner.scan(partition).await
    }
}

/// Blob of a [`StorageFaultContext`]: on a victim partition its armed
/// operations fail before they reach the wrapped blob, so a failed write
/// writes nothing and a failed sync syncs nothing.
pub(crate) struct StorageFaultBlob<B> {
    inner: B,
    fault: Option<(Arc<StorageFaultController>, Arc<str>)>,
}

impl<B> StorageFaultBlob<B> {
    fn fault(&self, op: Ops) -> Result<(), Error> {
        match &self.fault {
            Some((controller, partition)) => controller.inject(partition, op),
            None => Ok(()),
        }
    }
}

// A started sync draws its failure when it starts and delivers it when its
// handle is awaited; a started read draws and delivers when its handle is
// awaited, after the wrapped storage's read completed (in this stack it may
// complete before the handle exists), so an abandoned read injects nothing and
// a read the storage failed keeps its error. Either way the poll that receives
// the error is the one that acts on it.

impl<B: Blob> Blob for StorageFaultBlob<B> {
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.fault(Ops::READ)?;
        self.inner.read_at_buf(offset, len, bufs, options).await
    }

    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.fault(Ops::READ)?;
        self.inner.read_at(offset, len, options).await
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        // An empty write changes nothing and is no durability barrier, so it
        // cannot fail.
        let bufs = bufs.into();
        if !bufs.is_empty() {
            self.fault(Ops::WRITE)?;
            // A synced write is also a sync: the storage persists a clean
            // section's pages this way without calling `sync`.
            if options.contains(WriteOptions::SYNC) {
                self.fault(Ops::SYNC)?;
            }
        }
        self.inner.write_at(offset, bufs, options).await
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        self.fault(Ops::RESIZE)?;
        self.inner.resize(len).await
    }

    async fn sync(&self) -> Result<(), Error> {
        self.fault(Ops::SYNC)?;
        self.inner.sync().await
    }

    async fn start_sync(&self) -> Handle<()> {
        if let Some((controller, partition)) = &self.fault
            && let Some(failed) = controller.failed_start_sync(partition)
        {
            return failed;
        }
        self.inner.start_sync().await
    }

    async fn start_read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> Handle<Vec<IoBufsMut>> {
        let reads = self.inner.start_read_many(ranges, options).await;
        let Some((controller, partition)) = self.fault.clone() else {
            return reads;
        };
        // The wrapped storage may have read already: its error keeps its
        // cause, and only a non-empty read it completed can fail as injected.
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

/// A storage partition and what a flip may land in among its blobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Partition {
    /// The partition's name.
    pub(crate) name: String,
    /// What its blobs hold, which decides the flips that may land in them.
    pub(crate) kind: PartitionKind,
}

/// What the blobs of a partition hold, which decides the flips that may land
/// in them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PartitionKind {
    /// Blobs a flip of one blob slices in strides of the physical page of this
    /// logical page size ([`flip_closed_blob`]): the page size of a paged
    /// partition, or the same stride over a partition of framed blobs without
    /// pages.
    Sliced(NonZeroU16),
    /// The two copies of a metadata store
    /// ([`commonware_storage::metadata::Metadata`]), each a whole copy of the
    /// store under one checksum. Its open falls back to one copy when the
    /// other fails validation, and fails when both do. A flip of one blob
    /// never lands in it; a flip of both copies may
    /// ([`flip_both_metadata_copies`]).
    Metadata,
    /// A key or value partition of Marshal's finalized-block archive, whose
    /// recovery truncates a section at or above its commit marker at the first
    /// key page or value that fails its check. It recovers a torn write the
    /// same way, so it cannot tell a flip from one, and no flip lands in it.
    Unflipped,
}

impl Partition {
    /// Partition `name`, whose blobs a flip slices in strides of the physical
    /// page of `page_size`.
    pub(crate) fn sliced(name: impl Into<String>, page_size: NonZeroU16) -> Self {
        Self {
            name: name.into(),
            kind: PartitionKind::Sliced(page_size),
        }
    }

    /// Partition `name`, which holds a metadata store
    /// ([`PartitionKind::Metadata`]).
    pub(crate) fn metadata(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: PartitionKind::Metadata,
        }
    }

    /// Partition `name`, which no flip lands in ([`PartitionKind::Unflipped`]).
    /// A node's list of partitions still names it
    /// ([`super::stack::partitions`]): the list names every partition of the
    /// node, flipped or not.
    pub(crate) fn unflipped(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: PartitionKind::Unflipped,
        }
    }
}

/// Where a flip toggled bits ([`flip_selected`]): one byte of one blob, and
/// for a flip of both copies of a metadata store one byte of each copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Flip {
    /// The blob's partition.
    pub(crate) partition: String,
    /// The blob's name.
    pub(crate) name: Vec<u8>,
    /// The blob's length.
    pub(crate) len: u64,
    /// The offset of the flipped byte in the blob.
    pub(crate) offset: u64,
    /// The bit toggled in that byte, and in the byte of [`Self::other_copy`].
    pub(crate) mask: u8,
    /// The other copy of the metadata store of the partition, flipped with
    /// this blob, on a flip of both copies ([`flip_both_metadata_copies`]).
    pub(crate) other_copy: Option<FlippedCopy>,
}

/// The second copy of a metadata store that a flip of both copies toggled a
/// bit in ([`Flip::other_copy`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlippedCopy {
    /// The copy's blob name.
    pub(crate) name: Vec<u8>,
    /// The copy's length.
    pub(crate) len: u64,
    /// The offset of the flipped byte in the copy.
    pub(crate) offset: u64,
}

/// The size of a physical page of blobs whose logical pages hold `page_size`
/// bytes: a logical page and its checksum record.
pub(crate) const fn physical_page_size(page_size: NonZeroU16) -> u64 {
    page_size.get() as u64 + CHECKSUM_SIZE
}

/// A blob a flip may draw: one of more than one stride of its partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// The blob's partition.
    pub(crate) partition: String,
    /// The stride: the physical page of the partition's page size.
    pub(crate) physical: u64,
    /// The blob's name.
    pub(crate) name: Vec<u8>,
    /// The blob's length.
    pub(crate) len: u64,
}

/// Every blob of the sliced partitions of `partitions` that holds more than
/// one stride, the physical page of its partition's page size, in the order
/// of `partitions` and of their scans. An empty blob and a blob of one stride
/// or less are none: every byte of such a blob lies in its last stride, where
/// recovery trims what fails its check as it does after a torn write. No blob
/// of a metadata store ([`PartitionKind::Metadata`]) or of an unflipped
/// partition ([`PartitionKind::Unflipped`]) is one.
///
/// Call it as [`flip_closed_blob`] is called.
///
/// # Panics
///
/// Panics when a blob is still open after [`RELEASE_PASSES`] executor turns,
/// or when the runtime fails a scan or an open.
pub(crate) async fn flip_candidates(
    context: &deterministic::Context,
    partitions: &[Partition],
) -> Vec<Candidate> {
    let mut candidates = Vec::new();
    for partition in partitions {
        let PartitionKind::Sliced(page_size) = partition.kind else {
            continue;
        };
        #[cfg(test)]
        if !seams::may_flip(&partition.name) {
            continue;
        }
        let physical = physical_page_size(page_size);
        let names = match context.scan(&partition.name).await {
            Ok(names) => names,
            Err(Error::PartitionMissing(_)) => continue,
            Err(error) => panic!("storage_io: unable to scan {}: {error}", partition.name),
        };
        for name in names {
            let (blob, len) = open_released(context, &partition.name, &name).await;
            drop(blob);
            if len > physical {
                candidates.push(Candidate {
                    partition: partition.name.clone(),
                    physical,
                    name,
                    len,
                });
            }
        }
    }
    candidates
}

/// Toggles bit `bit % 8` of one byte outside the last stride of one blob of
/// the sliced partitions of `partitions` that holds more than one stride
/// ([`flip_candidates`]), and syncs it. A stride is the physical page of the
/// blob's partition's page size: a page of a paged blob, or a slice of the
/// same size of a blob of frames. The blob, the stride and the byte are drawn
/// from `controller`'s stream. Returns `None`, changing nothing, when no such
/// blob exists.
///
/// Call it on the raw runtime context after every task that owned these blobs
/// was aborted and its handle awaited. A blob such a task still holds is opened
/// again after one executor turn, at most [`RELEASE_PASSES`] times.
///
/// # Panics
///
/// Panics when a blob is still open after that, or when the runtime fails a
/// scan, an open, a read, a write or a sync.
pub(crate) async fn flip_closed_blob(
    context: &deterministic::Context,
    partitions: &[Partition],
    controller: &StorageFaultController,
    bit: u8,
) -> Option<Flip> {
    let mut candidates = flip_candidates(context, partitions).await;
    let count = u64::try_from(candidates.len()).expect("blob count fits in u64");
    if count == 0 {
        return None;
    }
    let index = usize::try_from(controller.draw(count)).expect("index fits in usize");
    let Candidate {
        partition,
        physical,
        name,
        len,
    } = candidates.swap_remove(index);
    let final_page = (len - 1) / physical;
    let page = controller.draw(final_page);
    let offset = page * physical + controller.draw(physical);
    let mask = 1u8 << (bit % 8);
    toggle(context, &partition, &name, offset, mask).await;
    Some(Flip {
        partition,
        name,
        len,
        offset,
        mask,
        other_copy: None,
    })
}

/// What a flip lands in, picked by the plan's bit select ([`flip_selected`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BitflipTarget {
    /// A non-final stride of a closed blob of more than one stride of a sliced
    /// partition ([`flip_closed_blob`]).
    SlicedPage,
    /// Both copies of one metadata store whose copies both hold at least
    /// [`METADATA_MIN_LEN`] bytes ([`flip_both_metadata_copies`]), or the
    /// target of [`Self::SlicedPage`] when no store has two such copies.
    BothMetadataCopies,
}

impl BitflipTarget {
    /// The target of bit select `bit`, which [`StorageIoPlan::from_bytes`]
    /// decodes into `0..=3`: an even one picks [`Self::SlicedPage`], an odd
    /// one [`Self::BothMetadataCopies`].
    const fn from_bit(bit: u8) -> Self {
        if bit.is_multiple_of(2) {
            Self::SlicedPage
        } else {
            Self::BothMetadataCopies
        }
    }
}

/// Flips what bit select `bit` picks ([`BitflipTarget::from_bit`]), toggling
/// bit `bit % 8` of each byte it flips: both copies of one metadata store
/// ([`flip_both_metadata_copies`]), or one blob of a sliced partition
/// ([`flip_closed_blob`]) for [`BitflipTarget::SlicedPage`] and when no
/// metadata store has two copies a flip of both may land in. Returns `None`,
/// changing nothing, when neither flips.
///
/// Call it as [`flip_closed_blob`] is called.
///
/// # Panics
///
/// Panics as [`flip_closed_blob`] and [`flip_both_metadata_copies`] do.
pub(crate) async fn flip_selected(
    context: &deterministic::Context,
    partitions: &[Partition],
    controller: &StorageFaultController,
    bit: u8,
) -> Option<Flip> {
    if BitflipTarget::from_bit(bit) == BitflipTarget::BothMetadataCopies
        && let Some(flip) = flip_both_metadata_copies(context, partitions, controller, bit).await
    {
        return Some(flip);
    }
    flip_closed_blob(context, partitions, controller, bit).await
}

/// The fewest bytes of a copy of a metadata store that a flip of both copies
/// lands in: a version of 8 bytes and a checksum of 4 bytes, what a sync of
/// an empty store writes. A copy of that many bytes that passes validation
/// fails it once one of its bits flips, since its checksum covers every byte
/// before it and catches any one flipped bit. An empty copy opens as an empty
/// store, so a store with one empty copy would open on it with no error after
/// a flip of the other.
const METADATA_MIN_LEN: u64 = 12;

/// The names of the two copies of a metadata store
/// ([`commonware_storage::metadata::Metadata`]).
const METADATA_COPIES: [&[u8]; 2] = [b"left", b"right"];

/// A metadata store a flip of both copies may draw
/// ([`both_metadata_candidates`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetadataCandidate {
    /// The store's partition.
    pub(crate) partition: String,
    /// The lengths of its two copies, in the order of [`METADATA_COPIES`].
    pub(crate) lens: [u64; 2],
}

/// Every metadata store of `partitions` ([`PartitionKind::Metadata`]) whose
/// two copies both hold at least [`METADATA_MIN_LEN`] bytes, in the order of
/// `partitions`. A partition that is missing, lacks a copy or has a shorter
/// copy is none.
///
/// Call it as [`flip_closed_blob`] is called.
///
/// # Panics
///
/// Panics when a blob is still open after [`RELEASE_PASSES`] executor turns,
/// or when the runtime fails a scan or an open.
pub(crate) async fn both_metadata_candidates(
    context: &deterministic::Context,
    partitions: &[Partition],
) -> Vec<MetadataCandidate> {
    let mut candidates = Vec::new();
    for partition in partitions {
        if partition.kind != PartitionKind::Metadata {
            continue;
        }
        #[cfg(test)]
        if !seams::may_flip(&partition.name) {
            continue;
        }
        let names = match context.scan(&partition.name).await {
            Ok(names) => names,
            Err(Error::PartitionMissing(_)) => continue,
            Err(error) => panic!("storage_io: unable to scan {}: {error}", partition.name),
        };
        if !METADATA_COPIES
            .iter()
            .all(|copy| names.iter().any(|name| name.as_slice() == *copy))
        {
            continue;
        }
        let mut lens = [0; 2];
        for (len, copy) in lens.iter_mut().zip(METADATA_COPIES) {
            let (blob, copy_len) = open_released(context, &partition.name, copy).await;
            drop(blob);
            *len = copy_len;
        }
        if lens.iter().all(|len| *len >= METADATA_MIN_LEN) {
            candidates.push(MetadataCandidate {
                partition: partition.name.clone(),
                lens,
            });
        }
    }
    candidates
}

/// Toggles bit `bit % 8` of one byte of each of the two copies of one metadata
/// store of `partitions` whose copies both hold at least [`METADATA_MIN_LEN`]
/// bytes ([`both_metadata_candidates`]), and syncs each. The store and the
/// byte of each copy are drawn from `controller`'s stream. A copy that passed
/// validation fails it after the flip, so the open of a store whose two copies
/// both passed validation fails. Returns `None`, changing nothing, when no
/// such store exists.
///
/// Call it as [`flip_closed_blob`] is called.
///
/// # Panics
///
/// Panics as [`flip_closed_blob`] does.
pub(crate) async fn flip_both_metadata_copies(
    context: &deterministic::Context,
    partitions: &[Partition],
    controller: &StorageFaultController,
    bit: u8,
) -> Option<Flip> {
    let mut candidates = both_metadata_candidates(context, partitions).await;
    let count = u64::try_from(candidates.len()).expect("store count fits in u64");
    if count == 0 {
        return None;
    }
    let index = usize::try_from(controller.draw(count)).expect("index fits in usize");
    let MetadataCandidate { partition, lens } = candidates.swap_remove(index);
    let mask = 1u8 << (bit % 8);
    let mut offsets = [0; 2];
    for ((offset, len), copy) in offsets.iter_mut().zip(lens).zip(METADATA_COPIES) {
        *offset = controller.draw(len);
        toggle(context, &partition, copy, *offset, mask).await;
    }
    let [left, right] = METADATA_COPIES;
    Some(Flip {
        partition,
        name: left.to_vec(),
        len: lens[0],
        offset: offsets[0],
        mask,
        other_copy: Some(FlippedCopy {
            name: right.to_vec(),
            len: lens[1],
            offset: offsets[1],
        }),
    })
}

/// Toggles the bits of `mask` in the byte at `offset` of blob `name` of
/// `partition`, and syncs the blob.
///
/// # Panics
///
/// Panics as [`open_released`] does, and when the runtime fails the read, the
/// write or the sync.
async fn toggle(
    context: &deterministic::Context,
    partition: &str,
    name: &[u8],
    offset: u64,
    mask: u8,
) {
    let (blob, _) = open_released(context, partition, name).await;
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
}

/// Opens blob `name` of `partition`, waiting one executor turn at a time, at
/// most [`RELEASE_PASSES`] times, while an aborted task still holds it.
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
                    passes < RELEASE_PASSES,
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

/// One record of a voter journal: its section, its offset in the section and
/// its encoded artifact.
pub(crate) type JournalRecord = (u64, u64, Vec<u8>);

/// A replay of a flipped journal that [`judge_journal_replay`] accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JournalReplay {
    /// Whether no section after the flipped one held a record before the flip.
    pub(crate) tail: bool,
    /// The count of records the journal held before the flip.
    pub(crate) held: usize,
    /// The count of records the replay returned, or the error that stopped it.
    pub(crate) kept: Result<usize, String>,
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
pub(crate) enum JournalFlipDivergence {
    /// The record at `section` and `offset` replays after the record at
    /// `previous`, which does not come before it.
    OutOfOrder {
        section: u64,
        offset: u64,
        previous: (u64, u64),
    },
    /// Section `section` replays records, and it held none.
    UnheldSection { section: u64 },
    /// Section `section`, which the flip did not change, replays `replayed`
    /// records that are not the `held` records it held.
    ChangedSection {
        section: u64,
        replayed: usize,
        held: usize,
    },
    /// The flipped section `section` replays `replayed` records that are not a
    /// prefix of the `held` records it held.
    NotAPrefix {
        section: u64,
        replayed: usize,
        held: usize,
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
        }
    }
}

/// Judges `replay`, the replay of a segmented journal after a flip changed its
/// section `flipped`, against `held`, the records it replayed before the flip.
/// A failed replay passes. A replay that returns records passes only as the
/// journal's recovery may return them: in strictly increasing (section,
/// offset) order, with no section that held no record, every other section
/// exactly as held, and the flipped section a prefix of what it held (empty
/// for a flip in its first page). The journal's recovery truncates a section
/// at a page whose checksum fails, in a synced section before the tail too,
/// so any prefix of the flipped section passes.
pub(crate) fn judge_journal_replay<E: fmt::Display>(
    held: &[JournalRecord],
    flipped: u64,
    replay: Result<Vec<JournalRecord>, E>,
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

impl CodecWrite for RawRecord {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.0);
    }
}

impl EncodeSize for RawRecord {
    fn encode_size(&self) -> usize {
        self.0.len()
    }
}

impl CodecRead for RawRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        let mut bytes = vec![0; buf.remaining()];
        buf.copy_to_slice(&mut bytes);
        Ok(Self(bytes))
    }
}

/// Replays the segmented journal in `partition` with the page layout of the
/// voter journal ([`open_journal`]), on a child of `context` with the
/// attribute `read = read`, and returns the stored bytes of every record in
/// replay order, or the error that stopped the open or the replay. The replay
/// is the journal's recovery, which truncates a torn tail; it needs no scheme
/// and decodes no record. While the runtime reports one of the journal's blobs
/// as open, it waits one executor turn and opens it again.
///
/// # Panics
///
/// Panics when a blob of the journal is still open after [`RELEASE_PASSES`]
/// executor turns.
pub(crate) async fn read_raw_journal(
    context: &deterministic::Context,
    partition: &str,
    read: u64,
) -> Result<Vec<JournalRecord>, String> {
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
                write_buffer: IO_BUFFER_SIZE,
                replay_buffer: IO_BUFFER_SIZE,
            },
            ReadOptions::DONT_CACHE,
        )
        .await;
        match opened {
            Ok(replay) => break replay,
            Err(JournalError::Runtime(Error::BlobAlreadyOpen(..))) => {
                assert!(
                    passes < RELEASE_PASSES,
                    "storage_io: the journal {partition} is still open after {passes} \
                     executor passes: it has an owner that no abort reached",
                );
                passes += 1;
                reschedule().await;
            }
            Err(error) => return Err(format!("{error:?}")),
        }
    };
    let mut records = Vec::new();
    while let Some(item) = replay.next().await {
        let (section, offset, _, RawRecord(bytes)) = item.map_err(|error| format!("{error:?}"))?;
        records.push((section, offset, bytes));
    }
    Ok(records)
}

/// A read-back of a journal that [`judge_journal_readback`] accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JournalReadback {
    /// The count of records the ground truth held.
    pub(crate) held: usize,
    /// The count of records the read-back returned.
    pub(crate) returned: usize,
    /// The count of sections of the ground truth that the read-back no longer
    /// returns.
    pub(crate) pruned: usize,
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
pub(crate) enum JournalReadbackDivergence {
    /// The record at `section` and `offset` returns after the record at
    /// `previous`, which does not come before it.
    OutOfOrder {
        section: u64,
        offset: u64,
        previous: (u64, u64),
    },
    /// No record returns in section `newest` or above, the highest section the
    /// ground truth held a record in; `returned` is the highest section that
    /// returns records, if any.
    LostNewest { newest: u64, returned: Option<u64> },
    /// Section `section` held records and returns none, while the lower
    /// section `oldest` returns records: only the oldest sections may be
    /// pruned.
    Hole { section: u64, oldest: u64 },
    /// Section `section` returns `returned` records that do not start with
    /// the `held` records it held.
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

/// Judges `after`, a read of a segmented journal after a later incarnation of
/// its owner ran on it and crashed, against `truth`, the read of the same
/// journal before that incarnation started. The incarnation may append records
/// and prune the oldest sections, and nothing else. `after` passes when its
/// records come in strictly increasing (section, offset) order and, unless
/// `truth` is empty, when it returns records in the newest section `truth`
/// held a record in or above, every section of `truth` that returns no record
/// is below the oldest that returns records, and every section of `truth` that
/// returns records starts with the records it held, each at the same offset
/// with the same bytes.
pub(crate) fn judge_journal_readback(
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

/// Reads the voter journal in `partition` ([`open_journal`]) on a child of
/// `context` with the attribute `read = read`, and returns every record it
/// replays, in replay order, or the error that stopped the open or the
/// replay. The open runs the journal's recovery, as the engine's next start
/// would.
///
/// # Panics
///
/// As [`open_journal`].
pub(crate) async fn read_journal<D: DigestTrait>(
    context: &deterministic::Context,
    scheme: &Scheme,
    partition: &str,
    read: u64,
) -> Result<Vec<JournalRecord>, String> {
    let context = context.child("storage_io").with_attribute("read", read);
    let mut replay = open_journal::<D>(&context, scheme, partition)
        .await
        .map_err(|error| format!("{error:?}"))?;
    let mut records = Vec::new();
    while let Some(item) = replay.next().await {
        let (section, offset, _, artifact) = item.map_err(|error| format!("{error:?}"))?;
        records.push((section, offset, artifact.encode().to_vec()));
    }
    Ok(records)
}

/// Opens the voter journal in `partition` on a child of `context` as the
/// engine opens it (`stack::start_simplex`), for proposals that carry payloads
/// of type `D` and certificates of `scheme`, and returns its recovery or the
/// error of the open. While the runtime reports one of its blobs as open, it
/// waits one executor turn and opens it again.
///
/// # Panics
///
/// Panics when a blob of the journal is still open after [`RELEASE_PASSES`]
/// executor turns.
async fn open_journal<D: DigestTrait>(
    context: &deterministic::Context,
    scheme: &Scheme,
    partition: &str,
) -> Result<Recovery<deterministic::Context, Artifact<Scheme, D>>, JournalError> {
    let mut passes = 0;
    loop {
        let opened = Journal::<_, Artifact<Scheme, D>>::init(
            context.child("journal"),
            JournalConfig {
                partition: partition.to_string(),
                compression: None,
                codec_config: scheme.certificate_codec_config(),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: IO_BUFFER_SIZE,
                replay_buffer: IO_BUFFER_SIZE,
            },
            ReadOptions::DONT_CACHE,
        )
        .await;
        match opened {
            Err(JournalError::Runtime(Error::BlobAlreadyOpen(..))) => {
                assert!(
                    passes < RELEASE_PASSES,
                    "storage_io: the voter journal {partition} is still open after {passes} \
                     executor passes: it has an owner that no abort reached",
                );
                passes += 1;
                reschedule().await;
            }
            opened => return opened,
        }
    }
}

/// Whether `partition` is a voter journal of the node whose partitions start
/// with `prefix`: the journal of its one Simplex engine, `{prefix}-simplex`, or
/// the journal of its engine of one epoch, `{prefix}-simplex-e{epoch}`.
pub(crate) fn is_voter_journal(prefix: &str, partition: &str) -> bool {
    partition
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix("-simplex"))
        .is_some_and(|rest| {
            rest.is_empty()
                || rest.strip_prefix("-e").is_some_and(|epoch| {
                    !epoch.is_empty() && epoch.bytes().all(|byte| byte.is_ascii_digit())
                })
        })
}

/// The voter journals of the node whose partitions start with `prefix` among
/// `partitions` ([`is_voter_journal`]), in their order.
fn voter_journals<'a>(
    prefix: &'a str,
    partitions: &'a [Partition],
) -> impl Iterator<Item = &'a str> + 'a {
    partitions
        .iter()
        .map(|partition| partition.name.as_str())
        .filter(move |name| is_voter_journal(prefix, name))
}

/// [`flip_selected`] over `partitions`, among which are the voter journals
/// of the node whose partitions start with `prefix` ([`is_voter_journal`]),
/// with the replay of a journal judged when the flip changed one of its blobs:
/// `read` replays a journal partition in a numbered read, every journal before
/// the flip and the flipped one after it, and the replay after it must be one
/// the journal's recovery may return ([`judge_journal_replay`]).
///
/// # Panics
///
/// Panics as [`flip_selected`] does, when a journal does not replay before
/// the flip, and with [`FLIP_DIVERGED`] on a replay after it that the judge
/// rejects.
pub(crate) async fn flip_judged<R>(
    context: &deterministic::Context,
    partitions: &[Partition],
    prefix: &str,
    controller: &StorageFaultController,
    bit: u8,
    read: R,
) -> Option<Flip>
where
    R: AsyncFn(&str, u64) -> Result<Vec<JournalRecord>, String>,
{
    let mut before = BTreeMap::new();
    for journal in voter_journals(prefix, partitions) {
        let records = read(journal, 0).await.unwrap_or_else(|error| {
            panic!(
                "storage_io: the voter journal {journal} does not replay before the flip: {error}"
            )
        });
        before.insert(journal.to_string(), records);
    }
    let flip = flip_selected(context, partitions, controller, bit).await?;
    #[allow(unused_mut, reason = "planted into by tests")]
    let Some(mut held) = before.remove(&flip.partition) else {
        return Some(flip);
    };
    let journal = flip.partition.as_str();
    let section = <[u8; 8]>::try_from(flip.name.as_slice())
        .map(u64::from_be_bytes)
        .expect("a voter journal blob is named by its section");
    #[cfg(test)]
    if seams::take(seams::Plant::FlipLosesUnflippedRecord) {
        let later = held
            .iter()
            .map(|(held_section, _, _)| *held_section)
            .fold(section, u64::max)
            + 1;
        held.push((later, 0, Vec::new()));
    }
    let replay =
        judge_journal_replay(&held, section, read(journal, 1).await).unwrap_or_else(|divergence| {
            panic!(
                "{FLIP_DIVERGED}: partition {journal}, section {section}, flipped offset {} mask \
                 {:#04x}: {divergence}",
                flip.offset, flip.mask,
            )
        });
    note(format!(
        "flip judged partition={journal} section={section} replay={replay}"
    ));
    Some(flip)
}

/// How long the victim's engine may take to stop after a failure reached its
/// code ([`StorageFaults::await_stop`]) or after a faulty restart, and how long
/// a replay of a flipped blob is watched.
pub(crate) const STOP_WINDOW: Duration = Duration::from_secs(1);

/// The interval at which the driver polls the victim's engine during
/// [`STOP_WINDOW`], and the wait after a window for a failure injected at its
/// end.
const STOP_POLL: Duration = Duration::from_millis(10);

/// The simulated time a plan adds to the restart phase at most: one stop
/// window and its last wait, one restart downtime, and one wait for the
/// restarted victim's new start. A plan acts once: the first stop, faulty
/// restart or flip spends it.
pub(crate) const STORAGE_IO_EXTRA: Duration = Duration::from_millis(
    (STOP_WINDOW.as_millis()
        + 2 * STOP_POLL.as_millis()
        + MAX_RESTART_DOWNTIME.as_millis()
        + MAX_RESTART_WAIT.as_millis()) as u64,
);

/// The prefix of the failure of a victim that did not stop within
/// [`STOP_WINDOW`] of a failure that reached its running engine's code.
pub(crate) const LIVE_FAILURE_SWALLOWED: &str = "STORAGE-IO violated: live failure swallowed";

/// The prefix of the failure of a victim that kept running after a failure
/// was injected into its restart.
pub(crate) const RESTART_FAILURE_SWALLOWED: &str = "STORAGE-IO violated: restart failure swallowed";

/// The prefix of the failure of a panic the hook did not let unwind.
pub(crate) const STRAY_PANIC: &str = "STORAGE-IO violated: stray panic";

/// The prefix of the failure of an engine that ended without a storage
/// failure that excuses it.
pub(crate) const UNEXPECTED_EXIT: &str = "STORAGE-IO violated: unexpected engine exit";

/// The prefix of the failure of a flipped voter journal whose replay is not
/// one its recovery may return.
pub(crate) const FLIP_DIVERGED: &str = "STORAGE-IO violated: flip diverged";

/// The prefix of the failure of a read-back of the victim's voter journal,
/// after the faulty incarnation of a restart plan crashed, that does not keep
/// the records the journal held before that incarnation.
pub(crate) const READBACK_DIVERGED: &str = "STORAGE-IO violated: read-back diverged";

/// The storage faults of one run of a restart schedule, on one victim
/// identity's partitions:
///
/// - The plan acts at restart event `trigger_step % events`, whose victim the
///   plan's victim takes over before the run's mode is decided, so every plan
///   meets a crash and a restart of its victim, and the victim counts as
///   restarted under I16.
/// - An I/O error plan arms the controller once from that event on
///   ([`StorageFaultController::arm_once`]): the first failure drawn is the
///   only one, so a victim that swallows or retries it meets no other that
///   would stop it. The failure reaches the victim's code when its error is
///   delivered, for a failed [`Blob::start_sync`] at the first poll of its
///   handle, or when it is swallowed
///   ([`StorageFaultController::observed`]). The victim's engine must stop
///   within [`STOP_WINDOW`] of that moment: the hook accepts a panic of one of
///   its tasks, which is the engine's stop as on a runtime that does not
///   catch panics, where the first task panic ends the node
///   ([`Self::panic_stop`]); the driver then crashes the victim. The
///   driver judges this at each event boundary, after each restart of the
///   victim, before each crash of the victim and at GST, from the times the
///   controller recorded. A failure drawn and not yet delivered opens no
///   window: a later delivery starts it, and a crash of the victim drops it
///   undelivered with its incarnation. A failure still undelivered at GST
///   may reach the victim after it: the victim is then left out of I16
///   ([`Self::unwatched`]), the window of a later delivery is judged at the
///   end of the run ([`Self::check_end`]), a victim that stops on it stays
///   down, and a failure no code received by then owes no stop: the victim
///   is crashed then and stays down, so no code receives it later. Once the
///   victim stops, the plan is spent and disarmed, and the victim restarts on
///   its durable storage after a downtime drawn from the controller's stream;
///   a crash of the victim due at that event then restarts it once more.
/// - A restart plan turns the victim's restart at that event into three
///   incarnations ([`Self::faulty_restart`]): each of its voter journals read
///   after the crash is that journal's ground truth; the faulty restart fails
///   the first open, read or scan its draw at the plan's rate hits, the
///   victim's engine must then stop within [`STOP_WINDOW`], and the victim is
///   crashed at the end of the window either way; the read-back of each journal must fail, and the
///   victim then stays down and unwatched under I16, or keep its ground truth
///   ([`judge_journal_readback`]); the victim then restarts without faults.
/// - A bit flip plan flips what its bit select picks at that crash
///   ([`flip_selected`]): one bit in a non-final page of one of the victim's
///   closed blobs of more than one page, outside its metadata stores and
///   Marshal's finalized-block archive ([`flip_closed_blob`]), or one bit in
///   each of the two copies of one of its metadata stores
///   ([`flip_both_metadata_copies`]). When the victim has nothing the flip
///   may land in, nothing flips: the plan is spent, and the victim restarts
///   with no panic excused and stays watched under I16. The
///   flip is beyond the durability contract of [`Blob`]: it tests that the
///   corruption stops the victim and that the cluster goes on without it. A
///   victim whose Simplex voter journal, or one of its epochs' voter journals,
///   flipped stays down for the rest of the run, so a journal that lost votes
///   cannot make it vote twice, and the journal's replay after the flip must
///   fail or return what it held before as its recovery may
///   ([`flip_judged`]). Any other victim restarts, and a panic of any of its
///   tasks that holds one of the [`CORRUPTION_ERRORS`] or is one of the
///   [`CORRUPTION_STOPS`] is accepted from then to the end of the run
///   ([`StorageFaultController::set_replay`]), since a flipped page may be
///   read at any time; a victim whose engine stops on such a panic stays
///   down. On a run whose plan flipped a bit, the other three nodes, a
///   quorum, are held to I16 without the victim, and every check of the run
///   covers all four nodes' records.
///
/// The victim's crash and its restarts begin a new incarnation of the
/// controller ([`StorageFaultController::begin_incarnation`]), so nothing one
/// incarnation received excuses a panic or a return of the next. A return is
/// excused only for the victim, after the hook accepted, in that incarnation,
/// a panic of one of its tasks. Any other return of an engine, and any panic
/// the hook did not let unwind ([`take_stray_panic`]), fails the run. GST ends
/// the plan's draws: nothing is drawn from then on, and only a stop of the
/// victim on a flipped blob, or on a failure undelivered at GST, is excused,
/// where a stop is the end of its engine or, on an I/O error plan, the first
/// accepted panic of one of its tasks ([`Self::panic_stop`]). An off plan
/// changes nothing in the run.
pub(crate) struct StorageFaults {
    plan: StorageIoPlan,
    controller: Option<Arc<StorageFaultController>>,
    victim: usize,
    step: usize,
    current: usize,
    partitions: Vec<Partition>,
    spent: bool,
    down: bool,
    flipped: Option<Flip>,
    /// Whether a failure drawn into the victim's incarnation before GST had
    /// not reached its code at GST.
    pending: bool,
}

impl Drop for StorageFaults {
    fn drop(&mut self) {
        if let Some(controller) = &self.controller {
            controller.clear_clock();
        }
    }
}

impl StorageFaults {
    /// The faults of an off plan: every call forwards.
    pub(crate) const fn none() -> Self {
        Self {
            plan: StorageIoPlan::OFF,
            controller: None,
            victim: 0,
            step: 0,
            current: 0,
            partitions: Vec::new(),
            spent: true,
            down: false,
            flipped: None,
            pending: false,
        }
    }

    /// The faults of `plan` on a run whose tape is `tape`, whose restart
    /// schedule `events` the plan's victim takes event `trigger_step % events`
    /// of, and whose victim's storage is `partitions` (`stack::partitions`),
    /// with the scope that puts its controller in force for the engines built
    /// while it lives. An off plan, or a run without restarts, has neither.
    pub(crate) fn arm(
        plan: StorageIoPlan,
        tape: &[u8],
        events: &mut [RestartEvent],
        partitions: impl FnOnce(&str) -> Vec<Partition>,
    ) -> (Self, Option<Scope>) {
        let identities: Vec<usize> = (0..NUM_IDENTITIES as usize).collect();
        Self::arm_among(plan, tape, events, &identities, partitions)
    }

    /// [`Self::arm`] with the victim among `victims`, the identities a
    /// restart may take: the plan's victim selector modulo their count picks
    /// one, and the plan the faults hold names it as its victim.
    pub(crate) fn arm_among(
        plan: StorageIoPlan,
        tape: &[u8],
        events: &mut [RestartEvent],
        victims: &[usize],
        partitions: impl FnOnce(&str) -> Vec<Partition>,
    ) -> (Self, Option<Scope>) {
        #[cfg(test)]
        seams::clear();
        if plan.is_mild() || events.is_empty() || victims.is_empty() {
            return (Self::none(), None);
        }
        let victim = victims[usize::from(plan.victim_select) % victims.len()];
        let plan = StorageIoPlan {
            victim_select: u8::try_from(victim).expect("an identity fits in a byte"),
            ..plan
        };
        let step = usize::from(plan.trigger_step) % events.len();
        events[step].victim = victim;
        let prefix = format!("engine-{victim}");
        let partitions = partitions(&prefix);
        let controller = Arc::new(StorageFaultController::new(prefix, tape));
        let scope = scope(controller.clone());
        let faults = Self {
            plan,
            controller: Some(controller),
            victim,
            step,
            current: 0,
            partitions,
            spent: false,
            down: false,
            flipped: None,
            pending: false,
        };
        (faults, Some(scope))
    }

    /// The plan.
    pub(crate) const fn plan(&self) -> StorageIoPlan {
        self.plan
    }

    /// The identity that stays down for the rest of the run, if a flip, a
    /// failed read-back of a restart plan, or the end of the run's judgment
    /// of a failure undelivered at GST took it.
    pub(crate) fn down_for_good(&self) -> Option<usize> {
        self.down.then_some(self.victim)
    }

    /// The failures injected over the run so far.
    pub(crate) fn injected_total(&self) -> usize {
        self.controller
            .as_ref()
            .map_or(0, |controller| controller.injected_total())
    }

    /// The identity I16 does not watch: the victim of a plan that flipped a
    /// bit of its storage, that left it down for good, or whose failure had
    /// not reached its code at GST.
    pub(crate) fn unwatched(&self) -> Option<usize> {
        (self.flipped.is_some() || self.down || self.pending).then_some(self.victim)
    }

    /// The identities of `nodes` that I16 watches: all but [`Self::unwatched`].
    pub(crate) fn watched(&self, nodes: impl IntoIterator<Item = usize>) -> Vec<usize> {
        nodes
            .into_iter()
            .filter(|node| self.unwatched() != Some(*node))
            .collect()
    }

    /// Whether the plan's one-time fault of `mode` is due at a crash of
    /// `node` at the current event.
    fn due(&self, node: usize, mode: StorageIoMode) -> bool {
        self.controller.is_some()
            && self.plan.mode == mode
            && node == self.victim
            && !self.spent
            && self.current >= self.step
    }

    /// Starts restart event `index`: an I/O error plan arms the controller
    /// from its step on, until it is spent.
    fn begin_step(&mut self, index: usize) {
        self.current = index;
        let Some(controller) = &self.controller else {
            return;
        };
        // The plan injects one failure per run: once one is injected, nothing
        // arms the plan again, and the victim must stop on it once it reaches
        // the victim's code.
        if self.plan.mode == StorageIoMode::IoError
            && !self.spent
            && !self.down
            && !controller.is_armed()
            && controller.injected_total() == 0
            && index >= self.step
        {
            controller.arm_once(self.plan.ops, self.plan.rate);
            #[cfg(test)]
            if seams::take(seams::Plant::SwallowLiveFailure) {
                controller.set_swallow(true);
            }
            note(format!("arm node={} {}", self.victim, self.plan));
        }
    }

    /// Fails the run on a panic the hook did not let unwind; nothing without a
    /// plan.
    pub(crate) fn check_stray_panic(&self) {
        if self.controller.is_none() {
            return;
        }
        if let Some(stray) = take_stray_panic() {
            panic!("{STRAY_PANIC}: {stray}");
        }
    }

    /// Whether the hook accepted a panic of a task of the victim `node` after
    /// the failure of an I/O error plan reached its code: the engine's stop
    /// on that failure, as on a runtime that does not catch panics, where the
    /// first task panic ends the node, even while its root task runs on.
    fn panic_stop<B, M, EC>(
        &self,
        node: &CorrectEngine<B, M, EC>,
        controller: &StorageFaultController,
    ) -> bool
    where
        B: Backend,
        M: Marshal,
        EC: ElectorConfig,
    {
        self.plan.mode == StorageIoMode::IoError
            && node.engine == self.victim
            && controller.observed() > 0
            && controller.accepted_panics() > 0
    }

    /// Requires a failure that reached the code of the victim `node` in its
    /// current incarnation to have stopped its engine within [`STOP_WINDOW`]
    /// of the first one ([`StorageFaultController::first_observed`]): its
    /// first accepted panic ([`Self::panic_stop`]) comes by then, waiting for
    /// the end of the window while it is open. A panic the hook did not let
    /// unwind during the wait fails the run first. Nothing for another node,
    /// for a failure drawn and not yet delivered, or for no failure; an end
    /// without an accepted panic is left to [`Self::judge_return`].
    async fn await_stop<B, M, EC>(
        &self,
        context: &deterministic::Context,
        node: &mut CorrectEngine<B, M, EC>,
        controller: &StorageFaultController,
    ) where
        B: Backend,
        M: Marshal,
        MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
        EC: ElectorConfig,
    {
        if node.engine != self.victim {
            return;
        }
        let observed = controller.observed();
        if observed == 0 {
            if controller.injected() > 0 {
                note(format!(
                    "pending node={} ops={} injected={}",
                    node.engine,
                    controller.failed_ops(),
                    controller.injected(),
                ));
            }
            return;
        }
        let first = controller
            .first_observed()
            .expect("the driver sets the clock before it arms the plan");
        let deadline = first + STOP_WINDOW;
        while !node.is_finished()
            && !self.panic_stop(node, controller)
            && context.current() < deadline
        {
            context.sleep(STOP_POLL).await;
        }
        self.check_stray_panic();
        if node.is_finished() && controller.accepted_panics() == 0 {
            return;
        }
        assert!(
            controller
                .first_accepted()
                .is_some_and(|stopped| stopped <= deadline),
            "{LIVE_FAILURE_SWALLOWED}: engine{} did not stop within {STOP_WINDOW:?} of the first \
             of {observed} injected failures of {} that reached it (reached at {:?}, stopped at \
             {:?}, {})",
            node.engine,
            controller.failed_ops(),
            since_start(Some(first)),
            since_start(controller.first_accepted()),
            self.plan,
        );
    }

    /// Judges a stop of `node`'s engine, if it stopped, and reports whether it
    /// did. A panic the hook did not accept fails the run first, so an end it
    /// caused is reported as that panic. Only the victim's stop after a panic
    /// the hook accepted in its current incarnation is excused: its engine
    /// ended, or, on the failure of an I/O error plan, a task of it panicked
    /// ([`Self::panic_stop`]). An excused stop spends and disarms the plan.
    /// Any other end fails the run.
    fn judge_return<B, M, EC>(
        &mut self,
        node: &mut CorrectEngine<B, M, EC>,
        controller: &StorageFaultController,
    ) -> bool
    where
        B: Backend,
        M: Marshal,
        MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
        EC: ElectorConfig,
    {
        let ended = node.is_finished();
        if !ended && !self.panic_stop(node, controller) {
            return false;
        }
        self.check_stray_panic();
        let accepted = controller.accepted_panics();
        assert!(
            node.engine == self.victim && accepted > 0,
            "{UNEXPECTED_EXIT}: engine{} ended without a storage failure that stopped it ({})",
            node.engine,
            self.plan,
        );
        note(format!(
            "stop node={} ops={} injected={} observed={} accepted={accepted} ended={ended} \
             observed_at={:?} stopped_at={:?}",
            node.engine,
            controller.failed_ops(),
            controller.injected(),
            controller.observed(),
            since_start(controller.first_observed()),
            since_start(controller.first_accepted()),
        ));
        self.spent = true;
        controller.disarm();
        true
    }

    /// Judges the engines at an event boundary: a stray panic fails the run, a
    /// failure that reached the running victim's code must stop its engine
    /// within [`STOP_WINDOW`] ([`Self::await_stop`]), and every stop is judged
    /// ([`Self::judge_return`]). The victim's excused stop crashes it and
    /// restarts it after a downtime drawn from the controller's stream, or
    /// leaves it down for good after a flip.
    async fn check_engines<B, M, EC>(
        &mut self,
        context: &deterministic::Context,
        cluster: &Cluster<M>,
        nodes: &mut [CorrectEngine<B, M, EC>],
    ) where
        B: Backend,
        M: Marshal,
        MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
        EC: ElectorConfig,
    {
        let Some(controller) = self.controller.clone() else {
            return;
        };
        #[cfg(test)]
        if let Some(planted) =
            seams::planted_flip_blob(context, controller.prefix(), &self.partitions).await
        {
            self.partitions.push(planted);
        }
        #[cfg(test)]
        if let Some(planted) =
            seams::planted_metadata_store(context, controller.prefix(), &self.partitions).await
        {
            self.partitions.push(planted);
        }
        #[cfg(test)]
        if seams::take(seams::Plant::StrayPanic) {
            let planted = Spawner::spawn(context.child("stray"), |_| async move {
                panic!("a planted panic outside the victim");
            });
            assert!(
                planted.await.is_err(),
                "the runtime catches the planted panic"
            );
        }
        #[cfg(test)]
        if (controller.delivered() || controller.replays())
            && seams::take(seams::Plant::UnrelatedVictimPanic)
        {
            let planted = Spawner::spawn(
                task(context.child("unrelated"), controller.prefix()),
                |_| async move {
                    let holds = std::hint::black_box(false);
                    assert!(holds, "{}", seams::UNRELATED_ASSERTION);
                },
            );
            assert!(
                planted.await.is_err(),
                "the runtime catches the planted panic"
            );
        }
        self.check_stray_panic();
        for node in nodes.iter_mut() {
            if self.down_for_good() == Some(node.engine) {
                continue;
            }
            self.await_stop(context, node, &controller).await;
            if !self.judge_return(node, &controller) {
                continue;
            }
            node.stop(context).await;
            controller.begin_incarnation();
            if self.flipped.is_some() {
                self.go_down();
                continue;
            }
            let byte = u8::try_from(controller.draw(256)).expect("a draw below 256 fits a byte");
            let downtime = draw_downtime(byte);
            context.sleep(downtime).await;
            let starts = node.observations.starts();
            node.resume(context, cluster).await;
            wait_for_progress(context, MAX_RESTART_WAIT, || {
                node.observations.starts() > starts
            })
            .await;
        }
    }

    /// Leaves the victim down for good: stopped on a flipped blob, after a
    /// failed read-back of a restart plan, or stopped or crashed by the end of
    /// the run's judgment of a failure undelivered at GST.
    fn go_down(&mut self) {
        self.down = true;
        note(format!("down node={}", self.victim));
    }

    /// Runs a restart schedule as [`super::runner::paced_restarts`] does, with
    /// the plan's faults: each event is judged at its boundary and after its
    /// restart ([`Self::check_engines`]), a crash of the victim goes through
    /// [`Self::restart`], the plan draws nothing while another identity is
    /// down, and an event whose victim is down for good does nothing. Ends the
    /// plan's draws at GST, after the last event: the engines are judged once
    /// more, and a failure still undelivered then is judged by
    /// [`Self::check_end`].
    pub(crate) async fn paced_restarts<B, M, EC>(
        &mut self,
        context: &deterministic::Context,
        cluster: &Cluster<M>,
        nodes: &mut [CorrectEngine<B, M, EC>],
        observations: &[EngineObservations],
        events: Vec<RestartEvent>,
    ) where
        B: Backend,
        M: Marshal,
        MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
        EC: ElectorConfig,
    {
        let Some(controller) = self.controller.clone() else {
            runner::paced_restarts(context, cluster, nodes, observations, events).await;
            return;
        };
        controller.set_clock(context);
        for (index, event) in events.into_iter().enumerate() {
            self.begin_step(index);
            let heights =
                1 + (event.delay.as_millis() as u64).saturating_sub(50) / DELAY_MS_PER_HEIGHT;
            let target = observations[event.victim].max_applied() + heights;
            wait_for_progress(context, MAX_RESTART_WAIT, || {
                observations[event.victim].max_applied() >= target
            })
            .await;
            self.check_engines(context, cluster, nodes).await;
            if self.down_for_good() == Some(event.victim) {
                note(format!("skip restart node={}: down for good", event.victim));
                continue;
            }
            let node = nodes
                .iter_mut()
                .find(|node| node.engine == event.victim)
                .expect("a restart event names a correct identity");
            if event.victim == self.victim {
                self.restart(context, cluster, node, event.downtime).await;
            } else {
                // Nothing is drawn while another identity is down, so the
                // victim meets no new failure beside it.
                let armed = controller.is_armed();
                controller.disarm();
                runner::restart_observed_with(context, cluster, node, event.downtime).await;
                if armed && !self.spent && controller.injected_total() == 0 {
                    controller.arm_once(self.plan.ops, self.plan.rate);
                }
            }
            // An end during the restart, or a failure injected into the
            // restarted victim, is judged now, before the next event.
            self.check_engines(context, cluster, nodes).await;
        }
        #[cfg(test)]
        seams::draw_before_gst(context, &controller).await;
        self.check_engines(context, cluster, nodes).await;
        controller.disarm();
        self.check_stray_panic();
        // The engines' last check judged every failure that reached the
        // victim's code, so one still in its incarnation is undelivered.
        self.pending = controller.injected() > 0 && controller.observed() == 0;
        #[cfg(test)]
        if self.pending {
            seams::release_after_gst();
        }
        note(format!(
            "gst {} injected={} flip={:?} down={:?} pending={}",
            self.plan,
            self.injected_total(),
            self.flipped,
            self.down_for_good(),
            self.pending,
        ));
    }

    /// Crashes the victim `node` and restarts it after `downtime`, with the
    /// plan's fault when it is due: a flip of its closed blobs, when it has
    /// one the flip may land in ([`flip_selected`]), or a faulty restart. Before the crash the
    /// plan stops injecting, a failure that already reached its running
    /// engine's code must stop it first ([`Self::await_stop`]), and a stop it
    /// made is judged; an I/O error plan that is not spent is armed again for
    /// the restart.
    async fn restart<B, M, EC>(
        &mut self,
        context: &deterministic::Context,
        cluster: &Cluster<M>,
        node: &mut CorrectEngine<B, M, EC>,
        downtime: Duration,
    ) where
        B: Backend,
        M: Marshal,
        MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
        EC: ElectorConfig,
    {
        let controller = self
            .controller
            .clone()
            .expect("a plan's victim has a controller");
        let flip = self.due(node.engine, StorageIoMode::Bitflip);
        let faulty = self.due(node.engine, StorageIoMode::IoErrorOnRestart);
        let armed = controller.is_armed();
        controller.disarm();
        self.await_stop(context, node, &controller).await;
        self.judge_return(node, &controller);
        let mut starts = node.observations.starts();
        node.stop(context).await;
        controller.begin_incarnation();
        if flip {
            self.spent = true;
            // The certificates of every epoch decode under one configuration,
            // so the scheme of the node's first epoch reads every journal.
            let scheme = node.scheme().clone();
            let partitions = self.partitions.as_slice();
            #[cfg(test)]
            let partitions = match seams::restricted_flip(controller.prefix(), partitions) {
                Some(journal) => {
                    seams::pad_journal::<M::Payload>(context, &scheme, &journal.name).await;
                    std::slice::from_ref(journal)
                }
                None => partitions,
            };
            self.flipped = flip_judged(
                context,
                partitions,
                controller.prefix(),
                &controller,
                self.plan.bit,
                async |journal, read| {
                    read_journal::<M::Payload>(context, &scheme, journal, read).await
                },
            )
            .await;
            note(format!("flip node={} {:?}", node.engine, self.flipped));
            if self
                .flipped
                .as_ref()
                .is_some_and(|flipped| is_voter_journal(controller.prefix(), &flipped.partition))
            {
                self.go_down();
                return;
            }
        }
        context.sleep(downtime).await;
        if faulty {
            // A faulty incarnation may record its start before it fails; the
            // wait below is for the clean one that replaced it.
            let Some(clean) = self
                .faulty_restart(context, cluster, node, &controller)
                .await
            else {
                return;
            };
            starts = clean;
        } else {
            if armed && !self.spent {
                controller.arm_once(self.plan.ops, self.plan.rate);
            }
            // A victim on a flipped blob may stop on it at any time.
            if flip && self.flipped.is_some() {
                controller.set_replay(true);
            }
            node.resume(context, cluster).await;
        }
        wait_for_progress(context, MAX_RESTART_WAIT, || {
            node.observations.starts() > starts || node.is_finished()
        })
        .await;
    }

    /// Runs the three incarnations of a due restart plan from the crashed
    /// victim `node`. Reads each of its voter journals as its ground truth
    /// ([`read_raw_journal`]), then restarts it with its opens, reads and
    /// scans failing at the plan's rate and crashes it at the end of
    /// [`STOP_WINDOW`]: when a failure was injected, its engine must have
    /// ended by then after a panic the hook accepted. A read of a journal
    /// after that crash that fails leaves the victim down for good, and the
    /// call returns `None`; one that returns records must keep its ground
    /// truth ([`Self::read_back`]), and the victim restarts without faults and
    /// with no panic excused. Returns the count of its starts before that
    /// clean restart.
    async fn faulty_restart<B, M, EC>(
        &mut self,
        context: &deterministic::Context,
        cluster: &Cluster<M>,
        node: &mut CorrectEngine<B, M, EC>,
        controller: &StorageFaultController,
    ) -> Option<usize>
    where
        B: Backend,
        M: Marshal,
        MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
        EC: ElectorConfig,
    {
        self.spent = true;
        let mut truths = Vec::new();
        for journal in voter_journals(controller.prefix(), &self.partitions) {
            let truth = read_raw_journal(context, journal, 0)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "storage_io: the voter journal {journal} does not replay after its \
                         crash: {error}"
                    )
                });
            truths.push((journal.to_string(), truth));
        }
        controller.begin_incarnation();
        controller.arm_once(RESTART_OPS, self.plan.rate);
        #[cfg(test)]
        if seams::take(seams::Plant::SwallowRestartFailure) {
            controller.set_swallow(true);
        }
        #[cfg(test)]
        if seams::take(seams::Plant::NoRestartFailure) {
            controller.disarm();
        }
        node.resume(context, cluster).await;
        #[cfg(test)]
        if seams::take(seams::Plant::UnrelatedInFaultyWindow) {
            let planted = Spawner::spawn(
                task(context.child("unrelated"), controller.prefix()),
                |_| async move {
                    let holds = std::hint::black_box(false);
                    assert!(holds, "{}", seams::UNRELATED_ASSERTION);
                },
            );
            assert!(
                planted.await.is_err(),
                "the runtime catches the planted panic"
            );
        }
        let deadline = context.current() + STOP_WINDOW;
        while !node.is_finished() && context.current() < deadline {
            context.sleep(STOP_POLL).await;
        }
        controller.disarm();
        controller.set_swallow(false);
        context.sleep(STOP_POLL).await;
        self.check_stray_panic();
        let finished = node.is_finished();
        let injected = controller.injected();
        note(format!(
            "restart node={} ops={} injected={injected} finished={finished}",
            node.engine,
            controller.failed_ops(),
        ));
        assert!(
            injected == 0 || finished,
            "{RESTART_FAILURE_SWALLOWED}: engine{} kept running {STOP_WINDOW:?} after \
             {injected} injected failures of its opens, reads and scans ({})",
            node.engine,
            self.plan,
        );
        self.judge_return(node, controller);
        node.stop(context).await;
        controller.begin_incarnation();
        for (journal, truth) in &truths {
            if !Self::read_back(context, node.engine, journal, truth).await {
                self.go_down();
                return None;
            }
        }
        let starts = node.observations.starts();
        node.resume(context, cluster).await;
        Some(starts)
    }

    /// Reads the voter journal `journal` of the victim `engine` back after
    /// its faulty incarnation's crash, and judges the read against `truth`,
    /// the read before that incarnation ([`judge_journal_readback`]): returns
    /// `false` when the read fails, `true` when it keeps the ground truth.
    ///
    /// # Panics
    ///
    /// Panics with [`READBACK_DIVERGED`] on a read that returns records and
    /// does not keep the ground truth.
    async fn read_back(
        context: &deterministic::Context,
        engine: usize,
        journal: &str,
        truth: &[JournalRecord],
    ) -> bool {
        // A planted fault of the read-back lands in a journal that held
        // records, where its change shows.
        #[cfg(test)]
        let planted = !truth.is_empty();
        #[cfg(test)]
        if planted && seams::take(seams::Plant::ReadbackLosesJournal) {
            context
                .remove(journal, None)
                .await
                .expect("the planted removal of the journal succeeds");
        }
        #[allow(unused_mut, reason = "planted into by tests")]
        let mut after = read_raw_journal(context, journal, 1).await;
        #[cfg(test)]
        if planted && seams::take(seams::Plant::ReadbackFails) {
            after = Err("a planted read failure".to_string());
        }
        #[cfg(test)]
        if let Ok(after) = &mut after
            && planted
            && seams::take(seams::Plant::ReadbackChangesRecord)
        {
            let kept = after
                .iter_mut()
                .find(|(section, offset, _)| {
                    truth
                        .iter()
                        .any(|(held, at, _)| held == section && at == offset)
                })
                .expect("the read-back keeps a record of the ground truth");
            kept.2[0] ^= 1;
        }
        let after = match after {
            Ok(after) => after,
            Err(error) => {
                note(format!(
                    "readback node={engine} partition={journal} failed: {error}"
                ));
                #[cfg(test)]
                seams::record_readback(format!("failed: {error}"));
                return false;
            }
        };
        let readback = judge_journal_readback(truth, &after).unwrap_or_else(|divergence| {
            panic!("{READBACK_DIVERGED}: engine{engine}, partition {journal}: {divergence}")
        });
        note(format!(
            "readback node={engine} partition={journal} {readback}"
        ));
        #[cfg(test)]
        seams::record_readback(readback.to_string());
        true
    }

    /// Judges the victim after GST and records what the plan did; nothing
    /// without a plan. The driver calls it after its post-GST wait. A panic
    /// the hook did not let unwind fails the run. A victim whose failure had
    /// not reached its code at GST is judged as at an event boundary
    /// ([`Self::await_stop`], [`Self::judge_return`]): a later delivery must
    /// have stopped it within [`STOP_WINDOW`], and it then stays down. When no
    /// code received the failure by now, it owes no stop, and the victim is
    /// crashed and stays down, so no code receives the failure later. A
    /// victim that ended on a panic accepted on its flipped blob stays down.
    /// The other engines are judged after the driver's last await
    /// ([`Self::check_settled`]).
    pub(crate) async fn check_end<B, M, EC>(
        &mut self,
        context: &deterministic::Context,
        nodes: &mut [CorrectEngine<B, M, EC>],
    ) where
        B: Backend,
        M: Marshal,
        MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
        EC: ElectorConfig,
    {
        let Some(controller) = self.controller.clone() else {
            return;
        };
        self.check_stray_panic();
        let victim = self.victim;
        if self.down_for_good().is_none()
            && let Some(node) = nodes.iter_mut().find(|node| node.engine == victim)
        {
            if self.pending {
                self.await_stop(context, node, &controller).await;
                if !self.judge_return(node, &controller) {
                    note(format!(
                        "undelivered node={} ops={} injected={}",
                        node.engine,
                        controller.failed_ops(),
                        controller.injected(),
                    ));
                }
                node.stop(context).await;
                controller.begin_incarnation();
                self.go_down();
            } else if self.flipped.is_some()
                && node.is_finished()
                && controller.accepted_panics() > 0
            {
                node.stop(context).await;
                controller.begin_incarnation();
                self.go_down();
            }
        }
        #[cfg(test)]
        seams::record(seams::Summary {
            plan: self.plan,
            injected_total: self.injected_total(),
            flipped: self.flipped.clone(),
            down: self.down_for_good(),
            pending: self.pending,
            spent: self.spent,
            partitions: controller.partitions(),
        });
    }

    /// Judges the engines after GST without waiting; nothing without a plan.
    /// A panic the hook did not let unwind fails the run, and so does the end
    /// of any engine but the victim left down for good or ended on a panic
    /// accepted on its flipped blob. The driver calls it after its last
    /// await, so every stop and every panic of the run is judged.
    pub(crate) fn check_settled<B, M, EC>(&self, nodes: &mut [CorrectEngine<B, M, EC>])
    where
        B: Backend,
        M: Marshal,
        MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
        EC: ElectorConfig,
    {
        let Some(controller) = &self.controller else {
            return;
        };
        self.check_stray_panic();
        let flip_stop = self.flipped.is_some() && controller.accepted_panics() > 0;
        for node in nodes {
            let excused = self.down_for_good() == Some(node.engine)
                || (node.engine == self.victim && flip_stop);
            assert!(
                excused || !node.is_finished(),
                "{UNEXPECTED_EXIT}: engine{} ended after GST ({})",
                node.engine,
                self.plan,
            );
        }
    }
}

/// The simulated time `at` as a duration since the epoch, where a run's clock
/// starts, if any.
fn since_start(at: Option<SystemTime>) -> Option<Duration> {
    at.and_then(|at| at.duration_since(SystemTime::UNIX_EPOCH).ok())
}

/// Records `line` on standard error with the fuzz log on.
fn note(line: String) {
    if std::env::var_os(REPORT_ENV).is_some() {
        eprintln!("storage_io: {line}");
    }
}

/// Test seams of the storage faults: planted faults of the driver and what the
/// last run's plan did.
#[cfg(test)]
pub(crate) mod seams {
    use super::{
        Artifact, DigestTrait, Duration, Flip, PAGE_SIZE, Partition, STOP_POLL, STOP_WINDOW,
        Scheme, StorageFaultContext, StorageFaultController, StorageIoPlan, SystemTime,
        WriteOptions, deterministic, open_journal, physical_page_size,
    };
    use crate::stateful::PublicKey;
    use commonware_consensus::types::{Epoch, Round, View};
    use commonware_macros::select;
    use commonware_p2p::{Blocker as _, simulated::Oracle};
    use commonware_runtime::{Clock as _, Handle, Spawner, Supervisor as _};
    use commonware_utils::channel::oneshot;
    use std::{
        cell::{Cell, RefCell},
        future::{Future, pending},
        sync::Arc,
    };

    /// A fault planted into the next run on this thread.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Plant {
        /// The I/O error plan's injected failures are swallowed: the victim
        /// runs on.
        SwallowLiveFailure,
        /// The restart plan's injected failures are swallowed.
        SwallowRestartFailure,
        /// A task outside the victim panics at the first event boundary.
        StrayPanic,
        /// The database resolver's task reads the victim's storage at its
        /// first poll and panics on a failure, as a failed serve does; no
        /// other victim operation fails ([`fail_resolver`]).
        FailResolver,
        /// At a flip in the voter journal, the read before the flip holds one
        /// more record, in a section after every section it held and the
        /// flipped one, so the replay after the flip lacks a record of a
        /// section the flip did not change.
        FlipLosesUnflippedRecord,
        /// At the first event boundary after a failure was delivered to the
        /// victim's current incarnation, or after its restart on a flipped
        /// blob, a task of the victim panics on an unrelated assertion.
        UnrelatedVictimPanic,
        /// The restart plan's controller is disarmed as soon as it is armed,
        /// so the faulty incarnation meets no failure and runs until its
        /// crash.
        NoRestartFailure,
        /// Right after the faulty restart of a restart plan, a task of the
        /// victim panics on an unrelated assertion.
        UnrelatedInFaultyWindow,
        /// Every blob of the victim's voter journal is removed after the
        /// faulty incarnation's crash, before the read-back.
        ReadbackLosesJournal,
        /// The read-back after the faulty incarnation's crash returns a record
        /// of the ground truth with one bit of its first byte flipped.
        ReadbackChangesRecord,
        /// The read-back after the faulty incarnation's crash fails.
        ReadbackFails,
        /// [`PAST_WINDOW`] before GST, the I/O error plan fails a started sync
        /// of the victim's storage ([`draw_before_gst`]); the database
        /// resolver's task polls its handle only after GST found the failure
        /// undelivered ([`release_after_gst`]), and then panics on it, as a
        /// failed serve does. No other victim operation fails.
        DeliverAfterGst,
        /// As [`Plant::DeliverAfterGst`], but the resolver serves on after it
        /// received the failure: the victim runs on.
        RunOnAfterGst,
        /// As [`Plant::DeliverAfterGst`], but the handle is polled right before
        /// the driver judges the storage faults at the end of the run, after
        /// its post-GST wait ([`release_at_end`]).
        DeliverAtEnd,
        /// As [`Plant::DeliverAtEnd`], but the resolver serves on after it
        /// received the failure: the victim runs on.
        RunOnAtEnd,
        /// As [`Plant::DeliverAfterGst`], but after GST the resolver spawns a
        /// task that polls the handle and panics on the failure, while the
        /// engine's root task runs on.
        ChildPanicsAfterGst,
        /// As [`Plant::DeliverAtEnd`], but the resolver spawns a task that
        /// polls the handle, emits an event I17 forbids [`WITHIN_WINDOW`]
        /// later, and then panics on the failure, while the engine's root task
        /// runs on.
        ForbiddenEventAtEnd,
        /// As [`Plant::DeliverAtEnd`], but the resolver spawns a task that
        /// polls the handle and panics on the failure [`WITHIN_WINDOW`] later,
        /// and half that time after the release one correct identity blocks
        /// another ([`release_at_end`]).
        BlockAtEnd,
        /// As [`Plant::DeliverAfterGst`], but the resolver would poll the
        /// handle only after the driver judged the storage faults at the end
        /// of the run ([`release_after_end`]): no code receives the failure.
        NeverDeliver,
        /// As [`Plant::NeverDeliver`], but the resolver never polls the
        /// handle, and a task of the driver panics on an unrelated assertion
        /// right after the driver judged the storage faults at the end of the
        /// run ([`release_after_end`]).
        StrayAfterEnd,
        /// Right before GST, the I/O error plan fails a started sync of the
        /// victim's storage, and a task the database resolver spawns polls its
        /// handle at once and panics on the failure, while the engine's root
        /// task runs on. No other victim operation fails.
        ChildPanics,
        /// As [`Plant::ChildPanics`], but the task panics [`PAST_WINDOW`]
        /// after it received the failure, and the engines are judged at GST,
        /// which comes [`LATE_GST`] after the draw.
        ChildPanicsLate,
        /// As [`Plant::ChildPanics`], but the task panics on an unrelated
        /// assertion [`WITHIN_WINDOW`] after it received the failure, and the
        /// victim runs on.
        ChildPanicsUnrelated,
        /// As [`Plant::ChildPanics`], but the task returns after it received
        /// the failure: the victim runs on.
        ChildRunsOn,
    }

    /// A wait past [`STOP_WINDOW`]: how long the failed sync of
    /// [`Plant::DeliverAfterGst`] and the plants like it stays unpolled
    /// before GST, and how long after it received the failure the task of
    /// [`Plant::ChildPanicsLate`] panics.
    pub(crate) const PAST_WINDOW: Duration = STOP_WINDOW.saturating_mul(2);

    /// How long after the draw of [`Plant::ChildPanicsLate`] GST comes: past
    /// [`PAST_WINDOW`].
    const LATE_GST: Duration = STOP_WINDOW.saturating_mul(3);

    /// How long after it received the failure the task of
    /// [`Plant::ChildPanicsUnrelated`] panics: inside [`STOP_WINDOW`].
    const WITHIN_WINDOW: Duration = STOP_WINDOW.checked_div(2).expect("a nonzero divisor");

    impl Plant {
        /// Whether the database resolver's task meets the plant
        /// ([`resolver_task`]), so no other victim operation fails.
        const fn resolver(self) -> bool {
            matches!(
                self,
                Self::FailResolver
                    | Self::DeliverAfterGst
                    | Self::RunOnAfterGst
                    | Self::DeliverAtEnd
                    | Self::RunOnAtEnd
                    | Self::ChildPanicsAfterGst
                    | Self::ForbiddenEventAtEnd
                    | Self::BlockAtEnd
                    | Self::NeverDeliver
                    | Self::StrayAfterEnd
                    | Self::ChildPanics
                    | Self::ChildPanicsLate
                    | Self::ChildPanicsUnrelated
                    | Self::ChildRunsOn
            )
        }

        /// Whether the resolver's task panics on the failed sync once it is
        /// released, rather than serving on.
        const fn panics_on_release(self) -> bool {
            matches!(
                self,
                Self::DeliverAfterGst | Self::DeliverAtEnd | Self::NeverDeliver
            )
        }
    }

    /// The message of the unrelated assertion of
    /// [`Plant::UnrelatedVictimPanic`], [`Plant::UnrelatedInFaultyWindow`],
    /// [`Plant::ChildPanicsUnrelated`] and [`Plant::StrayAfterEnd`].
    pub(crate) const UNRELATED_ASSERTION: &str = "a planted unrelated assertion of the victim";

    /// What the plan of a run did.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Summary {
        pub(crate) plan: StorageIoPlan,
        pub(crate) injected_total: usize,
        pub(crate) flipped: Option<Flip>,
        pub(crate) down: Option<usize>,
        /// Whether a failure drawn before GST had not reached the victim's
        /// code at GST.
        pub(crate) pending: bool,
        /// Whether the plan stopped the victim.
        pub(crate) spent: bool,
        /// Every partition the victim's contexts used.
        pub(crate) partitions: Vec<String>,
    }

    thread_local! {
        static PLANT: Cell<Option<Plant>> = const { Cell::new(None) };
        static FLIP_BLOB: Cell<bool> = const { Cell::new(false) };
        static METADATA_STORE: Cell<bool> = const { Cell::new(false) };
        static LAST: RefCell<Option<Summary>> = const { RefCell::new(None) };
        static CONFINED: RefCell<Option<String>> = const { RefCell::new(None) };
        static RESOLVER_READ: Cell<bool> = const { Cell::new(false) };
        static JOURNAL_FLIP: Cell<bool> = const { Cell::new(false) };
        static READBACKS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static PLANTED_SYNC: RefCell<Option<oneshot::Sender<Handle<()>>>> =
            const { RefCell::new(None) };
        static RELEASE: RefCell<Option<oneshot::Sender<()>>> = const { RefCell::new(None) };
        static DRAWN: Cell<Option<SystemTime>> = const { Cell::new(None) };
        static HELD: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    /// Plants `plant` into the next run on this thread; the guard restores
    /// what was planted before when it drops, so a run that unwinds before
    /// it takes the plant leaks nothing into the next test.
    #[must_use = "the plant lasts until the guard drops"]
    pub(crate) fn plant(plant: Plant) -> Planted {
        Planted {
            previous: PLANT.replace(Some(plant)),
        }
    }

    /// The guard of [`plant`].
    pub(crate) struct Planted {
        previous: Option<Plant>,
    }

    impl Drop for Planted {
        fn drop(&mut self) {
            PLANT.set(self.previous);
        }
    }

    /// Takes the planted fault if it is `plant`.
    pub(super) fn take(plant: Plant) -> bool {
        if PLANT.get() == Some(plant) {
            PLANT.set(None);
            return true;
        }
        false
    }

    /// Whether `plant` is planted, without taking it.
    pub(super) fn planted(plant: Plant) -> bool {
        PLANT.get() == Some(plant)
    }

    /// Plants [`Plant::FailResolver`] into the runs on this thread until the
    /// returned guard drops; nothing takes it.
    #[must_use = "the plant lasts until the guard drops"]
    pub(crate) fn fail_resolver() -> Planted {
        plant(Plant::FailResolver)
    }

    /// Confines the failures and the flips of the runs on this thread to
    /// partitions that contain `infix` until the returned guard drops.
    #[must_use = "the confinement lasts until the guard drops"]
    pub(crate) fn confine(infix: impl Into<String>) -> Confined {
        Confined {
            previous: CONFINED.replace(Some(infix.into())),
        }
    }

    /// The guard of [`confine`].
    pub(crate) struct Confined {
        previous: Option<String>,
    }

    impl Drop for Confined {
        fn drop(&mut self) {
            CONFINED.set(self.previous.take());
        }
    }

    /// Restricts the flip of the bit flip plans of the runs on this thread to
    /// the victim's voter journal, which [`pad_journal`] first extends by a
    /// section of more than one page, until the returned guard drops
    /// ([`restricted_flip`]).
    #[must_use = "the restriction lasts until the guard drops"]
    pub(crate) fn flip_journal() -> JournalFlip {
        JournalFlip {
            previous: JOURNAL_FLIP.replace(true),
        }
    }

    /// The guard of [`flip_journal`].
    pub(crate) struct JournalFlip {
        previous: bool,
    }

    impl Drop for JournalFlip {
        fn drop(&mut self) {
            JOURNAL_FLIP.set(self.previous);
        }
    }

    /// The first voter journal of the victim whose partitions carry `prefix`
    /// among its storage `partitions`, when [`flip_journal`] restricts the
    /// flip to it: the journal of its one Simplex engine, or of its engine of
    /// epoch zero.
    pub(super) fn restricted_flip<'a>(
        prefix: &str,
        partitions: &'a [Partition],
    ) -> Option<&'a Partition> {
        if !JOURNAL_FLIP.get() {
            return None;
        }
        let journal = partitions
            .iter()
            .find(|partition| super::is_voter_journal(prefix, &partition.name))
            .expect("the stack lists the victim's voter journal");
        Some(journal)
    }

    /// The certification records [`pad_journal`] appends: a few bytes each,
    /// together more than two pages.
    const PADDED_RECORDS: u64 = 512;

    /// Appends one section of [`PADDED_RECORDS`] certification records after
    /// every section of the voter journal in `partition`, opened as the engine
    /// opens it for payloads of type `D` and certificates of `scheme`, and
    /// syncs it. A flip in the journal then finds a blob of more than one page
    /// however little the run wrote. Call it once every task that owned the
    /// journal was aborted, before the flip reads the journal.
    pub(super) async fn pad_journal<D: DigestTrait>(
        context: &deterministic::Context,
        scheme: &Scheme,
        partition: &str,
    ) {
        let writer = context.child("pad_journal");
        let mut recovery = open_journal::<D>(&writer, scheme, partition)
            .await
            .unwrap_or_else(|error| {
                panic!("unable to open the voter journal {partition}: {error:?}")
            });
        while let Some(item) = recovery.next().await {
            item.unwrap_or_else(|error| {
                panic!("unable to replay the voter journal {partition}: {error:?}")
            });
        }
        let mut journal = recovery
            .finish()
            .unwrap_or_else(|error| panic!("unable to recover {partition}: {error:?}"));
        let section = journal.newest_section().map_or(0, |newest| newest + 1);
        for view in 0..PADDED_RECORDS {
            let round = Round::new(Epoch::zero(), View::new(view));
            journal = journal
                .append(section, &Artifact::Certification(round, true))
                .await
                .unwrap_or_else(|error| panic!("unable to append to {partition}: {error:?}"))
                .0;
        }
        journal
            .sync_all()
            .await
            .unwrap_or_else(|error| panic!("unable to sync {partition}: {error:?}"));
    }

    /// Whether `partition` lies inside the confinement of [`confine`].
    fn confined(partition: &str) -> bool {
        CONFINED.with_borrow(|infix| {
            infix
                .as_deref()
                .is_none_or(|infix| partition.contains(infix))
        })
    }

    /// The infix of the partition that [`plant_flip_blob`] writes its blob
    /// into.
    pub(crate) const FLIP_BLOB_INFIX: &str = "-planted-flip";

    /// Makes the runs on this thread write one blob of three pages into the
    /// victim partition `{prefix}-planted-flip`, which the engine never reads,
    /// at the first event boundary, and confines the flips (and failures) to
    /// it, until the returned guard drops: a flip then lands however little
    /// the run wrote.
    #[must_use = "the planted blob lasts until the guard drops"]
    pub(crate) fn plant_flip_blob() -> FlipBlob {
        FlipBlob {
            previous: FLIP_BLOB.replace(true),
            _confined: confine(FLIP_BLOB_INFIX),
        }
    }

    /// The guard of [`plant_flip_blob`].
    pub(crate) struct FlipBlob {
        previous: bool,
        _confined: Confined,
    }

    impl Drop for FlipBlob {
        fn drop(&mut self) {
            FLIP_BLOB.set(self.previous);
        }
    }

    /// Under [`plant_flip_blob`], writes through the runtime's own storage the
    /// blob of three pages into the planted partition of `prefix`, and
    /// returns that partition when `partitions` does not list it yet.
    pub(super) async fn planted_flip_blob(
        context: &deterministic::Context,
        prefix: &str,
        partitions: &[Partition],
    ) -> Option<Partition> {
        use commonware_runtime::{Blob as _, Storage as _};
        let name = format!("{prefix}{FLIP_BLOB_INFIX}");
        if !FLIP_BLOB.get() || partitions.iter().any(|partition| partition.name == name) {
            return None;
        }
        let (blob, _) = context
            .open(&name, b"planted")
            .await
            .expect("a planted blob opens");
        let len = usize::try_from(3 * physical_page_size(PAGE_SIZE)).expect("three pages fit");
        blob.write_at(0, vec![0u8; len], WriteOptions::default())
            .await
            .expect("a planted blob is written");
        blob.sync().await.expect("a planted blob syncs");
        Some(Partition::sliced(name, PAGE_SIZE))
    }

    /// The infix of the partition that [`plant_metadata_store`] writes its
    /// store into.
    pub(crate) const METADATA_STORE_INFIX: &str = "-planted-metadata";

    /// Makes the runs on this thread write a metadata store, synced twice so
    /// that both of its copies hold an entry, into the victim partition
    /// `{prefix}-planted-metadata`, which the engine never reads, at the first
    /// event boundary, and confines the flips (and failures) to it, until the
    /// returned guard drops: a flip of both copies then lands however little
    /// the run wrote.
    #[must_use = "the planted store lasts until the guard drops"]
    pub(crate) fn plant_metadata_store() -> MetadataStore {
        MetadataStore {
            previous: METADATA_STORE.replace(true),
            _confined: confine(METADATA_STORE_INFIX),
        }
    }

    /// The guard of [`plant_metadata_store`].
    pub(crate) struct MetadataStore {
        previous: bool,
        _confined: Confined,
    }

    impl Drop for MetadataStore {
        fn drop(&mut self) {
            METADATA_STORE.set(self.previous);
        }
    }

    /// Under [`plant_metadata_store`], writes the store into the planted
    /// partition of `prefix` ([`write_metadata_store`]), and returns that
    /// partition when `partitions` does not list it yet.
    pub(super) async fn planted_metadata_store(
        context: &deterministic::Context,
        prefix: &str,
        partitions: &[Partition],
    ) -> Option<Partition> {
        let name = format!("{prefix}{METADATA_STORE_INFIX}");
        if !METADATA_STORE.get() || partitions.iter().any(|partition| partition.name == name) {
            return None;
        }
        write_metadata_store(context, &name).await;
        Some(Partition::metadata(name))
    }

    /// Writes a metadata store into `partition` and syncs it twice, with an
    /// entry changed between the syncs, so that each of its two copies holds
    /// the entry.
    pub(crate) async fn write_metadata_store(context: &deterministic::Context, partition: &str) {
        use commonware_storage::metadata::{Config, Metadata};
        let mut store = Metadata::<_, u64, u64>::init(
            context.child("planted_metadata"),
            Config {
                partition: partition.to_string(),
                codec_config: (),
            },
        )
        .await
        .expect("a planted metadata store opens");
        for value in 1..=2 {
            store.put(0, value);
            store = store.sync().await.expect("a planted metadata store syncs");
        }
    }

    /// Whether a blob of `partition` may flip under the planted seams.
    pub(super) fn may_flip(partition: &str) -> bool {
        confined(partition)
    }

    /// Whether a failure of `partition` may be drawn under the planted seams.
    pub(super) fn may_fail(partition: &str) -> bool {
        confined(partition) && (resolver_plant().is_none() || RESOLVER_READ.get())
    }

    /// The planted fault the database resolver's task meets, if any.
    pub(super) fn resolver_plant() -> Option<Plant> {
        PLANT.get().filter(|plant| plant.resolver())
    }

    /// Runs `serve`, the database resolver's task of the victim of `context`,
    /// under `plant`. Under [`Plant::FailResolver`] it first reads the
    /// victim's storage, the one victim operation that may fail, and panics
    /// on a failure, as a failed serve does. Under the plants of
    /// [`draw_before_gst`] it serves while it waits for the handle of the
    /// failed sync, and then meets it as the plant says.
    pub(super) async fn resolver_task<E, F, Fut, T>(
        plant: Plant,
        context: StorageFaultContext<E>,
        serve: F,
    ) -> T
    where
        E: Spawner,
        F: FnOnce(StorageFaultContext<E>) -> Fut,
        Fut: Future<Output = T>,
    {
        let controller = context
            .controller
            .clone()
            .expect("a resolver task runs on the victim");
        if plant == Plant::FailResolver {
            RESOLVER_READ.set(true);
            let read = controller.inject(controller.prefix(), super::Ops::READ);
            RESOLVER_READ.set(false);
            if let Err(error) = read {
                panic!("failed to serve snapshot: {error}");
            }
            return serve(context).await;
        }
        let (sender, receiver) = oneshot::channel();
        PLANTED_SYNC.set(Some(sender));
        let planted = context.child("planted_sync");
        select! {
            served = serve(context) => served,
            _ = meet_planted_sync(plant, planted, receiver) => unreachable!("never returns"),
        }
    }

    /// Meets the handle of the failed sync that `receiver` brings as `plant`
    /// says, and never returns.
    async fn meet_planted_sync<E: Spawner>(
        plant: Plant,
        context: StorageFaultContext<E>,
        receiver: oneshot::Receiver<Handle<()>>,
    ) {
        let Ok(handle) = receiver.await else {
            return pending().await;
        };
        let controller = context
            .controller
            .clone()
            .expect("a resolver task runs on the victim");
        match plant {
            Plant::DeliverAfterGst
            | Plant::RunOnAfterGst
            | Plant::DeliverAtEnd
            | Plant::RunOnAtEnd
            | Plant::ChildPanicsAfterGst
            | Plant::ForbiddenEventAtEnd
            | Plant::BlockAtEnd
            | Plant::NeverDeliver => {
                let (sender, release) = oneshot::channel();
                RELEASE.set(Some(sender));
                if release.await.is_err() {
                    return pending().await;
                }
                if let (Some(drawn), Some(polled)) = (DRAWN.get(), controller.now()) {
                    HELD.set(polled.duration_since(drawn).ok());
                }
                if matches!(
                    plant,
                    Plant::ChildPanicsAfterGst | Plant::ForbiddenEventAtEnd | Plant::BlockAtEnd
                ) {
                    let wait = (plant != Plant::ChildPanicsAfterGst).then(|| {
                        let clock = controller.clock.lock();
                        clock
                            .as_ref()
                            .expect("the driver set the clock")
                            .sleep(WITHIN_WINDOW)
                    });
                    let _detached = context.spawn(move |_| async move {
                        let received = handle.await;
                        if let Some(wait) = wait {
                            wait.await;
                        }
                        if plant == Plant::ForbiddenEventAtEnd {
                            tracing::warn!(
                                target: super::super::trace_oracle::PROCESSOR,
                                "application rejected block"
                            );
                        }
                        if let Err(error) = received {
                            panic!("failed to serve snapshot: {error}");
                        }
                    });
                } else if let Err(error) = handle.await
                    && plant.panics_on_release()
                {
                    panic!("failed to serve snapshot: {error}");
                }
            }
            Plant::ChildPanics
            | Plant::ChildPanicsLate
            | Plant::ChildPanicsUnrelated
            | Plant::ChildRunsOn => {
                let wait = match plant {
                    Plant::ChildPanicsLate => Some(PAST_WINDOW),
                    Plant::ChildPanicsUnrelated => Some(WITHIN_WINDOW),
                    _ => None,
                };
                let wait = wait.map(|wait| {
                    let clock = controller.clock.lock();
                    clock
                        .as_ref()
                        .expect("the driver set the clock")
                        .sleep(wait)
                });
                let _detached = context.spawn(move |_| async move {
                    let received = handle.await;
                    if let Some(wait) = wait {
                        wait.await;
                    }
                    if plant == Plant::ChildPanicsUnrelated {
                        let holds = std::hint::black_box(false);
                        assert!(holds, "{UNRELATED_ASSERTION}");
                    }
                    if let Err(error) = received
                        && plant != Plant::ChildRunsOn
                    {
                        panic!("failed to serve snapshot: {error}");
                    }
                });
            }
            _ => {}
        }
        pending().await
    }

    /// Under a plant of the database resolver that draws before GST, fails a
    /// started sync of the victim's storage and hands its handle, unpolled,
    /// to the resolver's task of the running victim, then lets it run for
    /// one poll interval, [`PAST_WINDOW`] under [`Plant::DeliverAfterGst`]
    /// and the plants like it, or [`LATE_GST`] under
    /// [`Plant::ChildPanicsLate`].
    pub(super) async fn draw_before_gst(
        context: &deterministic::Context,
        controller: &Arc<StorageFaultController>,
    ) {
        let Some(plant) = resolver_plant().filter(|plant| *plant != Plant::FailResolver) else {
            return;
        };
        RESOLVER_READ.set(true);
        let failed = controller.failed_start_sync(controller.prefix());
        RESOLVER_READ.set(false);
        let failed = failed.expect("the plan is armed for syncs before GST");
        DRAWN.set(Some(context.current()));
        let sender = PLANTED_SYNC
            .take()
            .expect("the running victim's resolver waits for the failed sync");
        assert!(
            sender.send(failed).is_ok(),
            "the running victim's resolver takes the failed sync"
        );
        let wait = match plant {
            Plant::DeliverAfterGst
            | Plant::RunOnAfterGst
            | Plant::DeliverAtEnd
            | Plant::RunOnAtEnd
            | Plant::ChildPanicsAfterGst
            | Plant::ForbiddenEventAtEnd
            | Plant::BlockAtEnd
            | Plant::NeverDeliver
            | Plant::StrayAfterEnd => PAST_WINDOW,
            Plant::ChildPanicsLate => LATE_GST,
            _ => STOP_POLL,
        };
        context.sleep(wait).await;
    }

    /// Lets the resolver's task under [`Plant::DeliverAfterGst`],
    /// [`Plant::RunOnAfterGst`] or [`Plant::ChildPanicsAfterGst`] meet the
    /// handle of the failed sync.
    pub(super) fn release_after_gst() {
        if matches!(
            resolver_plant(),
            Some(Plant::DeliverAfterGst | Plant::RunOnAfterGst | Plant::ChildPanicsAfterGst)
        ) {
            release();
        }
    }

    /// Lets the resolver's task under [`Plant::DeliverAtEnd`] and the plants
    /// like it poll the handle of the failed sync, and waits one poll
    /// interval, so it does before the driver's next step; the driver calls
    /// it right before it judges the storage faults at the end of the run.
    /// Under [`Plant::BlockAtEnd`], identity 0 blocks identity 1 on the
    /// network of `oracle`, whose participants are `participants`, half of
    /// [`WITHIN_WINDOW`] after the release.
    pub(crate) async fn release_at_end(
        context: &deterministic::Context,
        oracle: &Oracle<PublicKey, deterministic::Context>,
        participants: &[PublicKey],
    ) {
        let Some(plant) = resolver_plant().filter(|plant| {
            matches!(
                plant,
                Plant::DeliverAtEnd
                    | Plant::RunOnAtEnd
                    | Plant::ForbiddenEventAtEnd
                    | Plant::BlockAtEnd
            )
        }) else {
            return;
        };
        release();
        if plant == Plant::BlockAtEnd {
            let mut control = oracle.control(participants[0].clone());
            let blocked = participants[1].clone();
            let delay = WITHIN_WINDOW.checked_div(2).expect("a nonzero divisor");
            context
                .child("planted_block")
                .spawn(move |context| async move {
                    context.sleep(delay).await;
                    commonware_p2p::block!(control, blocked, "planted block");
                });
        }
        context.sleep(STOP_POLL).await;
    }

    /// Lets the resolver's task under [`Plant::NeverDeliver`] poll the handle
    /// of the failed sync, if it still runs, or under [`Plant::StrayAfterEnd`]
    /// spawns a task that panics on an unrelated assertion, and waits one
    /// poll interval; the driver calls it right after it judges the storage
    /// faults at the end of the run.
    pub(crate) async fn release_after_end(context: &deterministic::Context) {
        match resolver_plant() {
            Some(Plant::NeverDeliver) => release(),
            Some(Plant::StrayAfterEnd) => {
                context.child("planted_stray").spawn(|_| async move {
                    let holds = std::hint::black_box(false);
                    assert!(holds, "{UNRELATED_ASSERTION}");
                });
            }
            _ => return,
        }
        context.sleep(STOP_POLL).await;
    }

    fn release() {
        if let Some(release) = RELEASE.take() {
            let _ = release.send(());
        }
    }

    /// Takes how long the failed sync of a released plant stayed unpolled
    /// after its draw, in the last run on this thread, if its handle was
    /// polled.
    pub(crate) fn take_held() -> Option<Duration> {
        HELD.take()
    }

    pub(super) fn record(summary: Summary) {
        LAST.set(Some(summary));
    }

    /// Clears what [`last`] and [`take_readbacks`] would take, and the
    /// handles the resolver seams pass, at the start of each run.
    pub(super) fn clear() {
        LAST.set(None);
        READBACKS.with(|readbacks| readbacks.borrow_mut().clear());
        PLANTED_SYNC.set(None);
        RELEASE.set(None);
        DRAWN.set(None);
        HELD.set(None);
    }

    /// Records the outcome of the read-back of the voter journal of a restart
    /// plan: what [`judge_journal_readback`] accepted, or the error of the
    /// read.
    pub(super) fn record_readback(outcome: String) {
        READBACKS.with(|readbacks| readbacks.borrow_mut().push(outcome));
    }

    /// Takes the read-back outcomes of the runs on this thread since the
    /// start of the last one.
    pub(crate) fn take_readbacks() -> Vec<String> {
        READBACKS.with(|readbacks| std::mem::take(&mut *readbacks.borrow_mut()))
    }

    /// Takes what the plan of the last run on this thread that reached its
    /// end did.
    pub(crate) fn last() -> Option<Summary> {
        LAST.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        Digest, NAMESPACE, QMDB_PAGE_SIZE,
        framing::{ConfigExtension as _, PROBE_TAPE_TAG, TAPE_PAD_TAG},
        input::{
            DatabaseExt, DbSyncExt, ProbeHeaderExt, PruneExt, RestartsExt, RunBaseExt,
            StateSyncExt, TwinsExt,
        },
    };
    use commonware_consensus::types::{Epoch, Round, View};
    use commonware_runtime::Runner as _;
    use std::collections::BTreeSet;

    const VICTIM: &str = "engine-2";

    /// The byte 0 of a plan of `mode`, `class` and `victim` selectors.
    const fn first(mode: u8, class: u8, victim: u8) -> u8 {
        mode | class << 3 | victim << 6
    }

    /// The byte 1 of a plan of `rate`, `step` and `bit` selectors.
    const fn second(rate: u8, step: u8, bit: u8) -> u8 {
        rate | step << 3 | bit << 6
    }

    fn plan(first: u8, second: u8) -> StorageIoPlan {
        StorageIoPlan::from_bytes([first, second])
    }

    fn controller(tape: &[u8]) -> Arc<StorageFaultController> {
        Arc::new(StorageFaultController::new(VICTIM.to_string(), tape))
    }

    fn is_io(result: Result<impl Sized, Error>) -> bool {
        matches!(result, Err(Error::Io(_)))
    }

    #[test]
    fn the_empty_tape_and_the_off_selectors_are_off() {
        assert_eq!(StorageIoPlan::draw(&[]), StorageIoPlan::OFF);
        assert_eq!(StorageIoPlan::default(), StorageIoPlan::OFF);
        assert!(StorageIoPlan::OFF.is_mild());
        assert_eq!(plan(0, 0), StorageIoPlan::OFF);
        for mode in 0..=3 {
            assert_eq!(plan(first(mode, 7, 3), 0xff), StorageIoPlan::OFF, "{mode}");
        }
    }

    #[test]
    fn the_mode_selector_splits_as_specified() {
        let modes: Vec<_> = (0..8).map(|mode| plan(first(mode, 0, 0), 0).mode).collect();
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
                        let io = plan(first(4, class, select), second(rate, step, 3));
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
                        let restart = plan(first(7, class, select), second(rate, step, 3));
                        assert_eq!(restart.ops, RESTART_OPS);
                        assert_eq!(restart.rate, RATES[rate as usize]);
                        assert_eq!(
                            (restart.victim_select, restart.trigger_step, restart.bit),
                            (select, step, 0)
                        );
                        let flip = plan(first(6, class, select), second(rate, step, select));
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
    fn the_victim_is_one_of_the_four_identities() {
        let victims: Vec<_> = (0..4)
            .map(|select| plan(first(4, 0, select), 0).victim())
            .collect();
        assert_eq!(victims, [0, 1, 2, 3]);
    }

    #[test]
    fn the_vector_names_every_field_without_spaces() {
        let io = plan(first(4, 3, 2), second(2, 3, 0));
        assert_eq!(
            io.to_string(),
            "storage_io=io[ops=read+sync,rate=20%,victim=2,step=3]"
        );
        let all = plan(first(5, 7, 0), second(7, 0, 0));
        assert_eq!(
            all.to_string(),
            "storage_io=io[ops=all,rate=100%,victim=0,step=0]"
        );
        let flip = plan(first(6, 0, 1), second(0, 2, 3));
        assert_eq!(
            flip.to_string(),
            "storage_io=bitflip[victim=1,step=2,bit=3]"
        );
        let restart = plan(first(7, 0, 0), second(4, 1, 0));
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

    /// A plan is the first two bytes of the tape's stream under its own tag,
    /// which no other stream or extension of the database-adapter inputs
    /// uses, and the controller draws from the same stream after them.
    #[test]
    fn the_plan_and_the_controller_draw_from_the_tagged_stream() {
        let tape: Vec<u8> = (0..64u8).map(|byte| byte.wrapping_mul(37)).collect();
        let mut tagged = FuzzRng::new(tape.iter().map(|byte| byte ^ GLUE_STORAGE_IO_TAG).collect());
        let mut bytes = [0u8; 4];
        tagged.fill(&mut bytes[..]);
        assert_eq!(StorageIoPlan::draw(&tape), plan(bytes[0], bytes[1]));
        let draws = controller(&tape);
        let mut rest = FuzzRng::new(tape.iter().map(|byte| byte ^ GLUE_STORAGE_IO_TAG).collect());
        rest.fill(&mut [0u8; 2][..]);
        for _ in 0..16 {
            assert_eq!(draws.draw(1_000), rest.random_range(0..1_000u64));
        }

        let mut tags = vec![
            RunBaseExt::FALLBACK_TAG,
            DatabaseExt::FALLBACK_TAG,
            PruneExt::<false>::FALLBACK_TAG,
            RestartsExt::FALLBACK_TAG,
            TwinsExt::FALLBACK_TAG,
            StateSyncExt::FALLBACK_TAG,
            DbSyncExt::FALLBACK_TAG,
            ProbeHeaderExt::FALLBACK_TAG,
            TAPE_PAD_TAG,
            PROBE_TAPE_TAG,
            super::super::stack::PIPELINE_TAG,
            super::super::sizes::SIZES_TAG,
        ];
        tags.push(PruneExt::<true>::FALLBACK_TAG);
        #[cfg(feature = "stateful-cert-mock-rollback-db")]
        tags.push(super::super::rollback::ROLLBACK_TAG);
        #[cfg(feature = "stateful-cert-mock-multi-epoch")]
        tags.push(super::super::multi_epoch::MultiEpochExt::FALLBACK_TAG);
        #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
        tags.extend([
            <super::super::net_faults::NetFaultsExt as crate::stateful::framing::PlanExtension>::FALLBACK_TAG,
            commonware_consensus_fuzz_core::clog::PLAN_TAG,
            commonware_consensus_fuzz_core::slow::PLAN_TAG,
        ]);
        assert!(!tags.contains(&GLUE_STORAGE_IO_TAG), "{tags:02x?}");
    }

    #[test]
    fn a_controller_matches_its_prefix_and_its_dashed_partitions() {
        let controller = controller(&[]);
        assert_eq!(controller.prefix(), VICTIM);
        for partition in ["engine-2", "engine-2-simplex", "engine-2-qmdb-log-journal"] {
            assert!(controller.matches(partition), "{partition}");
        }
        for partition in ["engine-1", "engine-20", "engine-2simplex", "engine", ""] {
            assert!(!controller.matches(partition), "{partition}");
        }
    }

    /// A scan of a marshal epoch-cache partition never fails and draws
    /// nothing; its other operations and the scans of every other partition
    /// fail as armed.
    #[test]
    fn a_scan_of_an_epoch_cache_partition_never_fails() {
        let controller = controller(&[]);
        controller.arm(Ops::ALL, 100);
        for partition in [
            "engine-2-cache-cache-0-verified-metadata",
            "engine-2-cache-cache-3-finalizations-key",
        ] {
            assert!(
                controller.inject(partition, Ops::SCAN).is_ok(),
                "{partition}"
            );
            assert!(
                controller.inject(partition, Ops::READ).is_err(),
                "{partition}"
            );
            assert!(
                controller.inject(partition, Ops::OPEN).is_err(),
                "{partition}"
            );
        }
        for partition in [
            "engine-2-cache-metadata",
            "engine-2-simplex",
            "engine-2-finalizations-key",
        ] {
            assert!(
                controller.inject(partition, Ops::SCAN).is_err(),
                "{partition}"
            );
        }
        assert_eq!(controller.injected(), 7);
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
            plain_hits.push(plain.inject("engine-2-simplex", Ops::READ).is_err());
            assert!(interleaved.inject("engine-2-simplex", Ops::WRITE).is_ok());
            assert!(interleaved.inject("engine-20-simplex", Ops::READ).is_ok());
            interleaved_hits.push(interleaved.inject("engine-2-simplex", Ops::READ).is_err());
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
        assert!((0..100).all(|_| plain.inject(VICTIM, Ops::READ).is_err()));
        assert_eq!(plain.failed_ops(), Ops::READ);
        plain.begin_incarnation();
        assert_eq!(plain.injected(), 0);
        assert_eq!(plain.failed_ops(), Ops::NONE);
        assert_eq!(plain.accepted_panics(), 0);
        assert_eq!(plain.injected_total(), hits + 101);
    }

    /// Armed operations of the victim's context fail on its partitions only,
    /// a failed write writes nothing, a context without the controller never
    /// fails, and the controller records every partition the victim's context
    /// used.
    #[test]
    fn the_wrapper_fails_only_armed_operations_on_the_victim_partitions() {
        deterministic::Runner::default().start(|context| async move {
            let controller = controller(&[7; 8]);
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let other = passthrough(context.child("other"));
            let journal = "engine-2-simplex";

            let (blob, _) = victim.open(journal, b"a").await.unwrap();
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
            let (elsewhere, _) = victim.open("engine-20-simplex", b"a").await.unwrap();
            elsewhere
                .write_at(0, vec![3; 8], WriteOptions::default())
                .await
                .unwrap();
            let (unwrapped, _) = other.open(journal, b"b").await.unwrap();
            unwrapped
                .write_at(0, vec![4; 8], WriteOptions::default())
                .await
                .unwrap();

            controller.arm(Ops::ALL, 100);
            assert!(is_io(victim.open("engine-2", b"c").await));
            assert!(is_io(victim.scan(journal).await));
            assert!(is_io(victim.remove(journal, Some(b"a")).await));
            assert!(is_io(blob.read_at(0, 8, ReadOptions::DONT_CACHE).await));
            assert!(is_io(blob.resize(0).await));
            assert!(is_io(blob.sync().await));
            assert!(is_io(blob.start_sync().await.await));
            assert_eq!(controller.injected(), 8);
            assert_eq!(controller.failed_ops(), Ops::ALL);
            elsewhere.sync().await.unwrap();
            victim.scan("engine-20-simplex").await.unwrap();
            unwrapped.sync().await.unwrap();
            unwrapped
                .read_at(0, 8, ReadOptions::DONT_CACHE)
                .await
                .unwrap();
            assert_eq!(other.scan(journal).await.unwrap().len(), 2);

            controller.disarm();
            blob.sync().await.unwrap();
            assert_eq!(controller.injected(), 8);
            assert_eq!(
                controller.partitions(),
                ["engine-2", "engine-2-simplex", "engine-20-simplex"]
            );
        });
    }

    /// Writes `bytes` to blob `name` of `partition` and syncs it.
    async fn write(context: &deterministic::Context, partition: &str, name: &[u8], bytes: &[u8]) {
        let (blob, _) = context.open(partition, name).await.unwrap();
        blob.write_at(0, bytes.to_vec(), WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
    }

    async fn read_all(context: &deterministic::Context, partition: &str, name: &[u8]) -> Vec<u8> {
        let (blob, len) = context.open(partition, name).await.unwrap();
        blob.read_at(0, len as usize, ReadOptions::DONT_CACHE)
            .await
            .unwrap()
            .coalesce()
            .as_ref()
            .to_vec()
    }

    /// A flip toggles one bit of a non-final page of a blob with more than
    /// one page, in any of the partitions it is given and in no other, and
    /// changes nothing when no blob of them has two pages: a missing
    /// partition, an empty blob and a blob of one page never flip.
    #[test]
    fn a_flip_toggles_one_bit_in_a_non_final_page_of_the_partitions() {
        deterministic::Runner::default().start(|context| async move {
            let controller = controller(&[9; 16]);
            let physical = physical_page_size(PAGE_SIZE);
            let partitions = [
                Partition::sliced("engine-2-a", PAGE_SIZE),
                Partition::sliced("engine-2-b", PAGE_SIZE),
            ];
            assert_eq!(
                flip_closed_blob(&context, &partitions, &controller, 0).await,
                None,
                "a missing partition has no blob",
            );
            write(&context, "engine-2-a", b"empty", &[]).await;
            assert_eq!(
                flip_closed_blob(&context, &partitions, &controller, 0).await,
                None,
                "an empty blob cannot flip",
            );
            let small = vec![0x5a; physical as usize];
            write(&context, "engine-2-a", b"small", &small).await;
            assert_eq!(
                flip_closed_blob(&context, &partitions, &controller, 0).await,
                None,
                "a blob of one page cannot flip",
            );
            let big = |len: u64, salt: u8| -> Vec<u8> {
                (0..len).map(|i| (i % 251) as u8 ^ salt).collect()
            };
            let blobs = [
                ("engine-2-a", &b"big"[..], big(3 * physical + 5, 1)),
                ("engine-2-b", &b"big"[..], big(2 * physical, 2)),
                ("engine-3-b", &b"big"[..], big(4 * physical, 3)),
            ];
            for (partition, name, bytes) in &blobs {
                write(&context, partition, name, bytes).await;
            }
            let mut flipped = BTreeSet::new();
            for bit in 0..16 {
                let mut before = Vec::new();
                for (partition, name, _) in &blobs {
                    before.push(read_all(&context, partition, name).await);
                }
                let flip = flip_closed_blob(&context, &partitions, &controller, bit)
                    .await
                    .expect("a blob has two pages");
                assert!(
                    partitions.iter().any(|p| p.name == flip.partition),
                    "{flip:?}"
                );
                assert_eq!(flip.name, b"big");
                assert_eq!(flip.mask, 1 << (bit % 8));
                for ((partition, name, _), before) in blobs.iter().zip(&before) {
                    let after = read_all(&context, partition, name).await;
                    let changed: Vec<usize> = (0..before.len())
                        .filter(|i| before[*i] != after[*i])
                        .collect();
                    if *partition != flip.partition {
                        assert!(changed.is_empty(), "{partition} changed");
                        continue;
                    }
                    assert_eq!(changed, [flip.offset as usize]);
                    assert_eq!(before[changed[0]] ^ after[changed[0]], flip.mask);
                    assert_eq!(flip.len, before.len() as u64);
                    let final_page = (flip.len - 1) / physical;
                    assert!(flip.offset < final_page * physical, "{flip:?}");
                }
                flipped.insert(flip.partition);
            }
            assert_eq!(flipped.len(), 2, "both partitions are drawn");
            assert_eq!(read_all(&context, "engine-2-a", b"small").await, small);
            assert!(read_all(&context, "engine-2-a", b"empty").await.is_empty());
        });
    }

    /// Each blob's pages are those of its own partition's page size: a blob
    /// of one physical page under its partition's size never flips, even
    /// when it spans pages of a smaller size, and every flip lands in a
    /// non-final physical page of its blob under its partition's size. An
    /// operation-log blob of seven operations of 42 or 65 bytes flips under
    /// [`QMDB_PAGE_SIZE`]; a blob of a metadata store or of a key or value
    /// partition of Marshal's finalized-block archive never flips, at any
    /// size.
    #[test]
    fn a_flip_slices_each_blob_by_its_partition_page_size() {
        deterministic::Runner::default().start(|context| async move {
            let controller = controller(&[7; 16]);
            let engine = Partition::sliced("engine-2-simplex", PAGE_SIZE);
            let database = Partition::sliced("engine-2-qmdb-log-journal-blobs", QMDB_PAGE_SIZE);
            let metadata = Partition::metadata("engine-2-qmdb-mmr-metadata");
            let blocks = Partition::unflipped("engine-2-blocks-value");
            let (large, small) = (
                physical_page_size(PAGE_SIZE),
                physical_page_size(QMDB_PAGE_SIZE),
            );
            assert!(small < 7 * 42 && 7 * 65 < large);
            let blob = |len: u64, salt: u8| -> Vec<u8> {
                (0..len).map(|i| (i % 251) as u8 ^ salt).collect()
            };
            let blobs = [
                (&engine, &b"one"[..], blob(7 * 65, 1)),
                (&engine, &b"two"[..], blob(large + 1, 2)),
                (&engine, &b"empty"[..], Vec::new()),
                (&database, &b"one"[..], blob(small, 3)),
                (&database, &b"keyless"[..], blob(7 * 42, 4)),
                (&database, &b"standard"[..], blob(7 * 65, 5)),
                (&metadata, &b"left"[..], blob(3 * large, 6)),
                (&metadata, &b"right"[..], blob(small, 7)),
                (&blocks, &b"section"[..], blob(3 * large, 8)),
            ];
            for (partition, name, bytes) in &blobs {
                write(&context, &partition.name, name, bytes).await;
            }
            let partitions = [
                engine.clone(),
                database.clone(),
                metadata.clone(),
                blocks.clone(),
            ];
            let expected: BTreeSet<_> = [
                (engine.name.clone(), b"two".to_vec(), large),
                (database.name.clone(), b"keyless".to_vec(), small),
                (database.name.clone(), b"standard".to_vec(), small),
            ]
            .into_iter()
            .collect();
            let candidates: BTreeSet<_> = flip_candidates(&context, &partitions)
                .await
                .into_iter()
                .map(|candidate| (candidate.partition, candidate.name, candidate.physical))
                .collect();
            assert_eq!(candidates, expected);
            let mut flipped = BTreeSet::new();
            for bit in 0..32 {
                let mut before = Vec::new();
                for (partition, name, _) in &blobs {
                    before.push(read_all(&context, &partition.name, name).await);
                }
                let flip = flip_closed_blob(&context, &partitions, &controller, bit)
                    .await
                    .expect("three blobs have two pages");
                for ((partition, name, _), before) in blobs.iter().zip(&before) {
                    let after = read_all(&context, &partition.name, name).await;
                    let changed: Vec<usize> = (0..before.len())
                        .filter(|i| before[*i] != after[*i])
                        .collect();
                    if partition.name != flip.partition || *name != flip.name.as_slice() {
                        assert!(changed.is_empty(), "{} {name:?} changed", partition.name);
                        continue;
                    }
                    assert_eq!(changed, [flip.offset as usize]);
                    assert_eq!(flip.len, before.len() as u64);
                    assert_eq!(before[changed[0]] ^ after[changed[0]], flip.mask);
                    let PartitionKind::Sliced(page_size) = partition.kind else {
                        panic!("a sliced blob flipped: {partition:?}");
                    };
                    let physical = physical_page_size(page_size);
                    let final_page = (before.len() as u64 - 1) / physical;
                    assert!(flip.offset < final_page * physical, "{flip:?}");
                }
                flipped.insert((flip.partition, flip.name));
            }
            let drawn: BTreeSet<_> = expected
                .into_iter()
                .map(|(partition, name, _)| (partition, name))
                .collect();
            assert_eq!(flipped, drawn, "every candidate is drawn");
        });
    }

    /// Bit selects `0` and `2` pick a flip of one sliced blob, and `1` and
    /// `3` a flip of both copies of a metadata store.
    #[test]
    fn each_bit_select_picks_its_flip_target() {
        assert_eq!(
            [0, 1, 2, 3].map(BitflipTarget::from_bit),
            [
                BitflipTarget::SlicedPage,
                BitflipTarget::BothMetadataCopies,
                BitflipTarget::SlicedPage,
                BitflipTarget::BothMetadataCopies,
            ]
        );
    }

    /// The stores a flip of both copies may draw are the metadata partitions
    /// whose two copies both hold at least [`METADATA_MIN_LEN`] bytes, in the
    /// order of the partitions: a missing partition, a store of two empty
    /// copies, of one copy, of one empty copy or of a copy one byte short is
    /// none, and neither is a sliced or unflipped partition whose blobs bear
    /// the copies' names. With no such store, nothing flips.
    #[test]
    fn a_flip_of_both_copies_draws_a_store_whose_copies_are_both_populated() {
        deterministic::Runner::default().start(|context| async move {
            let min = METADATA_MIN_LEN as usize;
            let stores = [
                ("engine-2-missing-metadata", None, None),
                ("engine-2-empty-metadata", Some(0), Some(0)),
                ("engine-2-left-metadata", Some(min), None),
                ("engine-2-single-metadata", Some(4 * min), Some(0)),
                ("engine-2-short-metadata", Some(min - 1), Some(4 * min)),
                ("engine-2-populated-metadata", Some(min), Some(4 * min)),
                ("engine-2-synced-metadata", Some(3 * min), Some(2 * min)),
            ];
            for (partition, left, right) in stores {
                for (copy, len) in METADATA_COPIES.into_iter().zip([left, right]) {
                    if let Some(len) = len {
                        write(&context, partition, copy, &vec![0xa5; len]).await;
                    }
                }
            }
            let mut partitions: Vec<_> = stores
                .iter()
                .map(|(partition, _, _)| Partition::metadata(*partition))
                .collect();
            let unpopulated = partitions.len() - 2;
            for partition in [
                Partition::sliced("engine-2-sliced", PAGE_SIZE),
                Partition::unflipped("engine-2-blocks-value"),
            ] {
                for copy in METADATA_COPIES {
                    write(&context, &partition.name, copy, &vec![0x5a; 4 * min]).await;
                }
                partitions.push(partition);
            }
            let min = METADATA_MIN_LEN;
            assert_eq!(
                both_metadata_candidates(&context, &partitions).await,
                [
                    MetadataCandidate {
                        partition: "engine-2-populated-metadata".to_string(),
                        lens: [min, 4 * min],
                    },
                    MetadataCandidate {
                        partition: "engine-2-synced-metadata".to_string(),
                        lens: [3 * min, 2 * min],
                    },
                ]
            );
            let mut ineligible = partitions[..unpopulated].to_vec();
            ineligible.extend_from_slice(&partitions[stores.len()..]);
            assert_eq!(
                flip_both_metadata_copies(&context, &ineligible, &controller(&[3; 16]), 1).await,
                None
            );
        });
    }

    /// A flip of both copies of a metadata store synced twice with an entry
    /// toggles one bit of each copy and nothing else, and the store's next
    /// open fails with the error of a store whose copies both fail validation,
    /// which holds one of the [`CORRUPTION_ERRORS`] displayed and
    /// debug-formatted. A sync of an empty store writes a copy of
    /// [`METADATA_MIN_LEN`] bytes.
    #[test]
    fn a_flip_of_both_copies_fails_the_open_of_the_store() {
        use commonware_storage::metadata::{self, Config, Metadata};
        deterministic::Runner::default().start(|context| async move {
            let config = |partition: &str| Config {
                partition: partition.to_string(),
                codec_config: (),
            };
            let empty = "engine-2-empty-metadata";
            Metadata::<_, u64, u64>::init(context.child("empty"), config(empty))
                .await
                .unwrap()
                .sync()
                .await
                .unwrap();
            let mut lens = Vec::new();
            for copy in METADATA_COPIES {
                lens.push(read_all(&context, empty, copy).await.len() as u64);
            }
            lens.sort_unstable();
            assert_eq!(lens, [0, METADATA_MIN_LEN]);

            for bit in 0..8u8 {
                let partition = format!("engine-2-store-{bit}-metadata");
                seams::write_metadata_store(&context, &partition).await;
                let mut before = Vec::new();
                for copy in METADATA_COPIES {
                    before.push(read_all(&context, &partition, copy).await);
                }
                assert!(
                    before
                        .iter()
                        .all(|copy| copy.len() as u64 > METADATA_MIN_LEN),
                    "{before:?}"
                );
                let flip = flip_both_metadata_copies(
                    &context,
                    &[Partition::metadata(partition.as_str())],
                    &controller(&[bit; 16]),
                    bit,
                )
                .await
                .expect("both copies hold an entry");
                assert_eq!(flip.partition, partition);
                assert_eq!(flip.mask, 1 << bit);
                let other = flip.other_copy.clone().expect("both copies flip");
                let flipped = [
                    (flip.name.clone(), flip.len, flip.offset),
                    (other.name, other.len, other.offset),
                ];
                for ((name, len, offset), (copy, before)) in
                    flipped.iter().zip(METADATA_COPIES.into_iter().zip(&before))
                {
                    assert_eq!(name.as_slice(), copy);
                    assert_eq!(*len, before.len() as u64);
                    let after = read_all(&context, &partition, copy).await;
                    let changed: Vec<usize> = (0..before.len())
                        .filter(|i| before[*i] != after[*i])
                        .collect();
                    assert_eq!(changed, [*offset as usize], "{flip:?}");
                    assert_eq!(before[changed[0]] ^ after[changed[0]], flip.mask);
                }
                match Metadata::<_, u64, u64>::init(context.child("reopened"), config(&partition))
                    .await
                {
                    Err(metadata::Error::Corruption(message)) => {
                        assert_eq!(message, "both metadata copies failed validation");
                        let error = metadata::Error::Corruption(message);
                        assert!(holds_corruption(&error.to_string()), "{error}");
                        assert!(holds_corruption(&format!("{error:?}")), "{error:?}");
                    }
                    Err(error) => panic!("{partition}: {error:?}"),
                    Ok(_) => panic!("{partition} opened after a flip of both copies"),
                }
            }
        });
    }

    /// Bit selects `1` and `3` flip both copies of a metadata store whose
    /// copies are both populated when there is one, and otherwise, as `0` and
    /// `2` always do, one sliced blob of more than one page; each flip toggles
    /// the bit of its bit select. With nothing a flip may land in, nothing
    /// flips.
    #[test]
    fn a_flip_of_both_copies_falls_back_to_a_sliced_blob() {
        deterministic::Runner::default().start(|context| async move {
            let physical = physical_page_size(PAGE_SIZE) as usize;
            let sliced = Partition::sliced("engine-2-journal", PAGE_SIZE);
            let store = Partition::metadata("engine-2-store-metadata");
            let partitions = [store.clone(), sliced.clone()];
            let controller = controller(&[5; 16]);
            write(&context, &sliced.name, b"big", &vec![0x11; 2 * physical]).await;
            write(&context, &store.name, b"left", &[0x22; 40]).await;
            write(&context, &store.name, b"right", &[]).await;
            for bit in 0..8 {
                let flip = flip_selected(&context, &partitions, &controller, bit)
                    .await
                    .expect("the sliced blob flips");
                assert_eq!(flip.partition, sliced.name, "{bit}");
                assert_eq!(flip.other_copy, None, "{bit}");
                assert_eq!(flip.mask, 1 << bit);
            }
            write(&context, &store.name, b"right", &[0x33; 40]).await;
            for bit in 0..8 {
                let flip = flip_selected(&context, &partitions, &controller, bit)
                    .await
                    .expect("a blob flips");
                let both = BitflipTarget::from_bit(bit) == BitflipTarget::BothMetadataCopies;
                let expected = if both { &store.name } else { &sliced.name };
                assert_eq!(&flip.partition, expected, "{bit}");
                assert_eq!(flip.other_copy.is_some(), both, "{bit}");
                assert_eq!(flip.mask, 1 << bit);
            }
            for bit in 0..4 {
                let only_store =
                    flip_selected(&context, std::slice::from_ref(&store), &controller, bit).await;
                let both = BitflipTarget::from_bit(bit) == BitflipTarget::BothMetadataCopies;
                assert_eq!(only_store.is_some(), both, "{bit}");
                assert_eq!(flip_selected(&context, &[], &controller, bit).await, None);
            }
        });
    }

    /// Under caught panics, a victim panic before any delivered failure, a
    /// victim panic after a swallowed one, and every panic of a task the
    /// victim's context did not spawn are stray. Once a failure is delivered
    /// to the victim's incarnation, a panic of any of its tasks, in any poll,
    /// unwinds into the runtime and is counted when its message carries the
    /// delivered error, also debug-quoted, until the next incarnation; a
    /// victim panic with another message (an unrelated assertion, an index out
    /// of bounds, a teardown, the delivered error followed by more of a
    /// partition name, a corruption error, a payload that is not a string)
    /// stays stray. Once the controller accepts a replay, a victim panic that
    /// holds a corruption error is accepted too, and an unrelated one stays
    /// stray. Once a panic of the incarnation is accepted, a victim panic
    /// that is a join stop is accepted too; one with more text, one outside
    /// the victim, and one in an incarnation with no accepted panic stay
    /// stray. Marshal's panic on a processed position that no stored block
    /// backs carries no storage error, and stays stray after a flip, also in
    /// a later incarnation.
    #[test]
    fn a_later_victim_panic_must_carry_the_failure_or_a_corruption_error() {
        let controller = controller(&[]);
        let _scope = scope(controller.clone());
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(|context| async move {
            let victim =
                StorageFaultContext::new(context.child("victim"), Some(controller.clone()));
            let other = passthrough(context.child("other"));
            let panics = |context: &StorageFaultContext<deterministic::Context>,
                          message: String| {
                context.child("task").spawn(move |_| async move {
                    panic!("{message}");
                })
            };
            let panics_any = |context: &StorageFaultContext<deterministic::Context>| {
                context.child("task").spawn(|_| async move {
                    panic::panic_any(0usize);
                })
            };
            let stray = |fragment: &str, accepted: usize| {
                let message = take_stray_panic().expect("a stray panic");
                assert!(message.contains(fragment), "{message}");
                assert_eq!(controller.accepted_panics(), accepted);
            };
            let corruption = || {
                format!(
                    "database initialization must succeed: {:?}",
                    commonware_storage::journal::Error::Runtime(Error::InvalidChecksum)
                )
            };
            let unrelated = [
                "an unrelated invariant failed",
                "mailbox closed",
                "index out of bounds: the len is 2 but the index is 3",
            ];

            assert!(
                panics(&victim, "failed to sync: io error".into())
                    .await
                    .is_err()
            );
            stray("failed to sync", 0);

            controller.arm(Ops::SCAN, 100);
            controller.set_swallow(true);
            assert!(!is_io(victim.scan(VICTIM).await));
            assert_eq!(controller.injected(), 1);
            assert!(
                panics(
                    &victim,
                    format!("failed to scan: storage_io: injected scan failure on {VICTIM}")
                )
                .await
                .is_err()
            );
            stray("failed to scan", 0);
            controller.set_swallow(false);

            // A task that survives its failure: its own later panic, and the
            // panic of another victim task, stop the victim on its error.
            let (failed_tx, failed_rx) = futures::channel::oneshot::channel();
            let (panic_tx, panic_rx) = futures::channel::oneshot::channel::<()>();
            let survivor = victim.child("task").spawn(|context| async move {
                let error = context.scan(VICTIM).await.expect_err("an injected failure");
                failed_tx.send(error.to_string()).unwrap();
                let _ = panic_rx.await;
                panic!("a later panic of the task that survived its failure: {error}");
            });
            let delivered = failed_rx.await.unwrap();
            assert_eq!(controller.injected(), 2);
            let carried = || format!("failed to persist: journal error: {delivered}");
            assert!(panics(&victim, carried()).await.is_err());
            assert_eq!(controller.accepted_panics(), 1);
            panic_tx.send(()).unwrap();
            assert!(survivor.await.is_err());
            assert_eq!(controller.accepted_panics(), 2);
            assert_eq!(take_stray_panic(), None);

            for message in unrelated {
                assert!(panics(&victim, message.into()).await.is_err());
                stray(message, 2);
            }
            assert!(panics_any(&victim).await.is_err());
            stray("panicked at", 2);
            for longer in [format!("{delivered}-other"), format!("{delivered}0")] {
                let message = format!("failed to persist: {longer}");
                assert!(panics(&victim, message).await.is_err());
                stray(&longer, 2);
            }
            let quoted = format!("failed to persist: {:?}", delivered.as_str());
            assert!(panics(&victim, quoted).await.is_err());
            assert_eq!(controller.accepted_panics(), 3);
            assert_eq!(take_stray_panic(), None);
            assert!(panics(&victim, corruption()).await.is_err());
            stray("InvalidChecksum", 3);
            assert!(panics(&other, carried()).await.is_err());
            stray("failed to persist", 3);

            controller.disarm();
            controller.begin_incarnation();
            assert!(panics(&victim, carried()).await.is_err());
            stray("failed to persist", 0);

            controller.set_replay(true);
            assert!(panics(&victim, corruption()).await.is_err());
            assert_eq!(controller.accepted_panics(), 1);
            assert_eq!(take_stray_panic(), None);
            for message in unrelated {
                assert!(panics(&victim, message.into()).await.is_err());
                stray(message, 1);
            }
            assert!(panics_any(&victim).await.is_err());
            stray("panicked at", 1);
            assert!(panics(&other, corruption()).await.is_err());
            stray("InvalidChecksum", 1);
            let processed = "processed position must be backed by a stored block";
            assert!(panics(&victim, processed.into()).await.is_err());
            stray(processed, 1);

            let join = JOIN_STOPS[0];
            assert!(panics(&victim, join.into()).await.is_err());
            assert_eq!(controller.accepted_panics(), 2);
            assert_eq!(take_stray_panic(), None);
            assert!(panics(&victim, format!("{join}: more")).await.is_err());
            stray(join, 2);
            assert!(panics(&other, join.into()).await.is_err());
            stray(join, 2);
            controller.begin_incarnation();
            assert!(panics(&victim, join.into()).await.is_err());
            stray(join, 0);

            assert!(controller.replays());
            assert!(panics(&victim, processed.into()).await.is_err());
            stray(processed, 0);
        });
    }

    /// Each corruption error holds the storage error it names as the
    /// victim's stack renders it, the error of a metadata store whose copies
    /// both fail validation holds one as each store of the victim's stack
    /// renders it, each corruption stop holds its own message, and none holds
    /// an unrelated assertion, an index out of bounds, a teardown or a
    /// corruption stop's text followed by more.
    #[test]
    fn each_corruption_error_holds_the_storage_error_it_names() {
        use commonware_glue::stateful::db::InitError;
        use commonware_storage::{archive, journal, merkle, merkle::mmr, metadata, qmdb};
        type DbError = InitError<qmdb::Error<mmr::Family>, u8>;
        let layout = || journal::Error::OffsetDataMismatch {
            section: 1,
            offset: 2,
            expected_len: 3,
            actual_len: 4,
        };
        let checksum = || journal::Error::ChecksumMismatch(1, 2);
        let corruption = || journal::Error::Corruption("a torn blob".into());
        let page = || journal::Error::Runtime(Error::InvalidChecksum);
        let copies =
            || metadata::Error::Corruption("both metadata copies failed validation".into());
        let rendered = [
            format!(
                "failed to get successor block: journal error: {}",
                checksum()
            ),
            format!(
                "failed to get cached block: {:?}",
                archive::Error::Journal(checksum())
            ),
            format!(
                "read-back failed to read the database: {}",
                qmdb::Error::<mmr::Family>::Journal(corruption())
            ),
            format!(
                "database initialization must succeed: {:?}",
                DbError::Database(qmdb::Error::Journal(corruption()))
            ),
            format!(
                "read-back failed to read the database: {}",
                qmdb::Error::<mmr::Family>::Journal(page())
            ),
            format!(
                "database initialization must succeed: {:?}",
                DbError::Database(qmdb::Error::Journal(page()))
            ),
            format!(
                "database initialization must succeed: {:?}",
                DbError::TargetMismatch {
                    expected: 1,
                    recovered: 2,
                }
            ),
            format!("failed to get block: {}", archive::Error::RecordCorrupted),
            format!(
                "failed to initialize verified archive: {:?}",
                archive::Error::RecordCorrupted
            ),
            format!(
                "read-back failed to read the database: {}",
                qmdb::Error::<mmr::Family>::Journal(layout())
            ),
            format!(
                "database initialization must succeed: {:?}",
                DbError::Database(qmdb::Error::Journal(layout()))
            ),
            format!(
                "read-back failed to read the database: {}",
                qmdb::Error::<mmr::Family>::Merkle(merkle::Error::DataCorrupted(
                    "could not read digest at requested pos"
                ))
            ),
            format!(
                "database initialization must succeed: {:?}",
                DbError::Database(qmdb::Error::DataCorrupted("a stored root"))
            ),
            format!(
                "read-back failed to read the database: {}",
                qmdb::Error::<mmr::Family>::Metadata(copies())
            ),
            format!("failed to initialize application metadata: {:?}", copies()),
        ];
        assert_eq!(CORRUPTION_ERRORS.len(), rendered.len());
        for (error, message) in CORRUPTION_ERRORS.iter().zip(&rendered) {
            assert!(message.contains(error), "{error} in {message}");
            assert!(holds_corruption(message), "{message}");
        }
        for message in [
            format!("failed to initialize metadata: {:?}", copies()),
            format!("failed to load sync metadata: {:?}", copies()),
            format!(
                "failed to initialize blocks archive: {:?}",
                archive::Error::Metadata(copies())
            ),
            format!(
                "failed to initialize finalizations archive: {:?}",
                archive::Error::from(journal::Error::Metadata(copies()))
            ),
            format!(
                "database initialization must succeed: {:?}",
                DbError::Database(qmdb::Error::Journal(journal::Error::Metadata(copies())))
            ),
            format!(
                "database initialization must succeed: {:?}",
                DbError::Database(qmdb::Error::Metadata(copies()))
            ),
        ] {
            assert!(holds_corruption(&message), "{message}");
        }
        for stop in CORRUPTION_STOPS {
            assert!(holds_corruption(stop), "{stop}");
        }
        for unrelated in [
            seams::UNRELATED_ASSERTION,
            "index out of bounds: the len is 2 but the index is 3",
            "mailbox closed",
            "failed to initialize finalizations archive: mailbox closed",
        ] {
            assert!(!holds_corruption(unrelated), "{unrelated}");
        }
    }

    /// The corruption stops are the messages of Marshal's epoch cache that
    /// fails to initialize one of its five archives.
    #[test]
    fn the_corruption_stops_are_the_epoch_cache_archives_that_fail_to_initialize() {
        let messages: Vec<String> = [
            "verified",
            "notarized",
            "certified",
            "notarizations",
            "finalizations",
        ]
        .iter()
        .map(|name| format!("failed to initialize {name} archive"))
        .collect();
        assert_eq!(CORRUPTION_STOPS, messages);
    }

    /// A root spawned for the victim's prefix is a victim task, its children
    /// spawned through a [`task`] context too, and a root of another prefix
    /// is not.
    #[test]
    fn the_victim_root_and_its_task_contexts_are_victim_tasks() {
        let controller = controller(&[]);
        let observed = controller.clone();
        let _scope = scope(controller.clone());
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(|context| async move {
            controller.arm(Ops::SCAN, 100);
            let root = spawn_root(context.child("root"), VICTIM, |context| async move {
                let storage = wrap(context.child("storage"), VICTIM);
                storage.scan(VICTIM).await.expect("unable to scan");
            });
            assert!(root.await.is_err());
            assert_eq!(observed.accepted_panics(), 1);
            assert_eq!(take_stray_panic(), None);

            let child = spawn_root(context.child("root"), VICTIM, |context| async move {
                let helper = task(context.child("helper"), VICTIM).spawn(|_| async move {
                    let storage = wrap(context.child("storage"), VICTIM);
                    storage.scan(VICTIM).await.expect("unable to scan");
                });
                let _ = helper.await;
            });
            assert!(child.await.is_ok());
            assert_eq!(observed.accepted_panics(), 2);
            assert_eq!(take_stray_panic(), None);

            let other = spawn_root(context.child("root"), "engine-1", |_| async move {
                panic!("a panic of another node's root");
            });
            assert!(other.await.is_err());
            assert_eq!(observed.accepted_panics(), 2);
            assert!(take_stray_panic().is_some());
            assert!(!is_io(
                wrap(context.child("storage"), "engine-1")
                    .scan(VICTIM)
                    .await
            ));
        });
    }

    /// Runs `body` on a deterministic runtime with caught panics, inside a
    /// suspended-sync scope and a [`scope`] of `controller`, so [`wrap`]
    /// builds the engine's full stack.
    fn with_engine_scopes<F, Fut>(controller: &Arc<StorageFaultController>, body: F)
    where
        F: FnOnce(deterministic::Context) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let _faults = scope(controller.clone());
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let cfg = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(cfg).start(body);
    }

    /// In the engine's stack, a synced write is faulted once as a write and
    /// as a sync, before any byte reaches the suspension: it writes nothing.
    /// An empty write is not faulted.
    #[test]
    fn a_failed_synced_write_of_the_engine_stack_writes_nothing() {
        let controller = controller(&[]);
        let armed = controller.clone();
        with_engine_scopes(&controller, |context| async move {
            let stack = wrap(context.child("victim"), VICTIM);
            let (blob, _) = stack.open(VICTIM, b"a").await.unwrap();
            blob.write_at(0, vec![1; 8], WriteOptions::SYNC)
                .await
                .unwrap();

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
            let stack = wrap(context.child("victim"), VICTIM);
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

    /// A started sync that fails draws its failure when it starts, and the
    /// failure reaches the victim's code, which times it, when its handle is
    /// first polled: a dropped handle never reaches it. A swallowed failure
    /// reaches it at its draw. The first panic the hook accepts is timed too.
    #[test]
    fn a_failed_start_sync_is_observed_when_its_handle_is_first_polled() {
        let controller = controller(&[]);
        let observed = controller.clone();
        with_engine_scopes(&controller, |context| async move {
            observed.set_clock(&context);
            let stack = wrap(context.child("victim"), VICTIM);
            let (blob, _) = stack.open(VICTIM, b"a").await.unwrap();
            blob.write_at(0, vec![1; 8], WriteOptions::default())
                .await
                .unwrap();
            observed.arm(Ops::SYNC, 100);

            drop(blob.start_sync().await);
            assert_eq!((observed.injected(), observed.observed()), (1, 0));
            let sync = blob.start_sync().await;
            assert_eq!((observed.injected(), observed.observed()), (2, 0));
            context.sleep(Duration::from_secs(2)).await;
            assert_eq!(observed.first_observed(), None);
            let polled = context.current();
            assert!(is_io(sync.await));
            assert_eq!(observed.observed(), 1);
            assert_eq!(observed.first_observed(), Some(polled));

            observed.begin_incarnation();
            assert_eq!((observed.observed(), observed.first_observed()), (0, None));
            observed.swallow_next();
            let drawn = context.current();
            let swallowed = blob.start_sync().await;
            assert_eq!((observed.injected(), observed.observed()), (1, 1));
            assert_eq!(observed.first_observed(), Some(drawn));
            context.sleep(Duration::from_secs(1)).await;
            swallowed
                .await
                .expect("a swallowed failure leaves the sync to storage");
            assert_eq!(observed.first_observed(), Some(drawn));

            observed.begin_incarnation();
            let panicked = Arc::new(Mutex::new(None));
            let at = panicked.clone();
            let engine = stack.child("engine").spawn(|context| async move {
                let (blob, _) = context.open(VICTIM, b"b").await.unwrap();
                let sync = blob.start_sync().await;
                context.sleep(Duration::from_secs(1)).await;
                *at.lock() = Some(context.current());
                sync.await.expect("unable to sync");
            });
            assert!(engine.await.is_err());
            assert_eq!(observed.accepted_panics(), 1);
            let panicked = *panicked.lock();
            assert!(panicked.is_some());
            assert_eq!(observed.first_observed(), panicked);
            assert_eq!(observed.first_accepted(), panicked);
            assert_eq!(take_stray_panic(), None);
            observed.clear_clock();
        });
    }

    /// In the engine's stack, a started read draws its failure when its
    /// handle is awaited: an abandoned read injects nothing, an awaited one
    /// delivers its failure to the awaiting poll, whose panic is accepted, a
    /// read the storage fails keeps the storage's error, and an empty one
    /// draws nothing.
    #[test]
    fn a_started_read_of_the_engine_stack_fails_when_awaited() {
        let controller = controller(&[]);
        let armed = controller.clone();
        let observed = controller.clone();
        with_engine_scopes(&controller, |context| async move {
            let stack = wrap(context.child("victim"), VICTIM);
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
                context.sleep(Duration::from_millis(1)).await;
                read.await.expect("unable to read");
            });
            assert!(engine.await.is_err());
            assert_eq!(observed.injected(), 1);
            assert_eq!(observed.accepted_panics(), 1);
            assert_eq!(take_stray_panic(), None);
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

    /// Three restart events of node 0.
    fn events() -> Vec<RestartEvent> {
        vec![
            RestartEvent {
                delay: Duration::from_millis(50),
                victim: 0,
                downtime: Duration::ZERO,
            };
            3
        ]
    }

    /// A plan's victim takes over the event at its trigger step, and I16
    /// watches every node until the plan flips a bit of the victim's storage,
    /// then every node but the victim; an off plan changes neither.
    #[test]
    fn the_victim_of_a_flip_is_left_out_of_the_watched_nodes() {
        let mut off_events = events();
        let (off, scope) =
            StorageFaults::arm(StorageIoPlan::OFF, &[], &mut off_events, |_| Vec::new());
        assert!(scope.is_none());
        assert_eq!(off_events, events());
        assert_eq!(off.watched(0..4), [0, 1, 2, 3]);

        let mut flip_events = events();
        let (mut faults, _scope) = StorageFaults::arm(
            plan(first(6, 0, 2), second(0, 4, 0)),
            &[1, 2, 3],
            &mut flip_events,
            |_| Vec::new(),
        );
        assert_eq!(
            flip_events
                .iter()
                .map(|event| event.victim)
                .collect::<Vec<_>>(),
            [0, 2, 0]
        );
        assert_eq!(faults.unwatched(), None);
        assert_eq!(faults.watched(0..4), [0, 1, 2, 3]);
        faults.flipped = Some(Flip {
            partition: "engine-2-finalizations-value".to_string(),
            name: vec![0],
            len: 2 * physical_page_size(PAGE_SIZE),
            offset: 0,
            mask: 1,
            other_copy: None,
        });
        assert_eq!(faults.unwatched(), Some(2));
        assert_eq!(faults.watched(0..4), [0, 1, 3]);
    }

    /// A victim that a failed read-back of a restart plan left down, without a
    /// flip, is left out of the watched nodes too.
    #[test]
    fn the_victim_left_down_by_a_failed_readback_is_left_out_of_the_watched_nodes() {
        let mut restart_events = events();
        let (mut faults, _scope) = StorageFaults::arm(
            plan(first(7, 0, 2), second(0, 4, 0)),
            &[1, 2, 3],
            &mut restart_events,
            |_| Vec::new(),
        );
        assert_eq!(faults.unwatched(), None);
        assert_eq!(faults.watched(0..4), [0, 1, 2, 3]);
        faults.go_down();
        assert!(faults.flipped.is_none());
        assert_eq!(faults.down_for_good(), Some(2));
        assert_eq!(faults.unwatched(), Some(2));
        assert_eq!(faults.watched(0..4), [0, 1, 3]);
    }

    /// A plant a run never takes is gone once its guard drops, even when the
    /// run unwinds first.
    #[test]
    fn a_plant_is_undone_when_its_guard_drops_on_unwind() {
        let unwound = std::panic::catch_unwind(|| {
            let _planted = seams::plant(seams::Plant::StrayPanic);
            assert!(seams::planted(seams::Plant::StrayPanic));
            panic!("a run that fails before it takes its plant");
        });
        assert!(unwound.is_err());
        assert!(!seams::planted(seams::Plant::StrayPanic));
    }

    /// An I/O error plan arms from its trigger step on, and never again once
    /// a failure was injected, also after a restart re-armed it and the
    /// failure hit the restarted victim before the next step.
    #[test]
    fn an_io_error_plan_never_arms_again_after_an_injection() {
        let mut events = events();
        let (mut faults, _scope) = StorageFaults::arm(
            plan(first(4, 0, 2), second(6, 1, 0)),
            &[1, 2, 3],
            &mut events,
            |_| Vec::new(),
        );
        let controller = faults
            .controller
            .clone()
            .expect("an armed plan has a controller");
        faults.begin_step(0);
        assert!(!controller.is_armed(), "armed before its trigger step");
        faults.begin_step(1);
        assert!(controller.is_armed());
        assert!(controller.inject(VICTIM, Ops::READ).is_err());
        assert!(!controller.is_armed());
        faults.begin_step(2);
        assert!(!controller.is_armed(), "armed again after an injection");
        controller.begin_incarnation();
        faults.begin_step(2);
        assert!(!controller.is_armed(), "armed again in a new incarnation");
    }

    #[test]
    fn a_scope_puts_its_controller_in_force_until_it_drops() {
        assert!(current().is_none());
        let outer = controller(&[]);
        {
            let _outer = scope(outer.clone());
            assert!(victim(VICTIM).is_some_and(|c| Arc::ptr_eq(&c, &outer)));
            assert!(victim("engine-2-simplex").is_none());
            assert!(victim("engine-1").is_none());
            let inner = Arc::new(StorageFaultController::new("engine-1".to_string(), &[]));
            {
                let _inner = scope(inner.clone());
                assert!(victim("engine-1").is_some());
                assert!(victim(VICTIM).is_none());
            }
            assert!(current().is_some_and(|c| Arc::ptr_eq(&c, &outer)));
        }
        assert!(current().is_none());
    }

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
    ) -> Result<JournalReplay, JournalFlipDivergence> {
        judge_journal_replay(&held(), flipped, Ok::<_, String>(after))
    }

    fn kept(kept: usize, tail: bool) -> Result<JournalReplay, JournalFlipDivergence> {
        Ok(JournalReplay {
            tail,
            held: 6,
            kept: Ok(kept),
        })
    }

    #[test]
    fn a_whole_or_a_failed_replay_passes() {
        for flipped in 0..=2 {
            let tail = flipped == 2;
            assert_eq!(judge(flipped, held()), kept(6, tail));
            let failed = judge_journal_replay(&held(), flipped, Err("checksum"));
            assert_eq!(
                failed,
                Ok(JournalReplay {
                    tail,
                    held: 6,
                    kept: Err("checksum".into()),
                })
            );
        }
        let shown = |flipped, replay: Result<Vec<JournalRecord>, &str>| {
            judge_journal_replay(&held(), flipped, replay)
                .unwrap()
                .to_string()
        };
        assert_eq!(shown(0, Ok(held_at(&[3, 4, 5]))), "kept(3/6) tail=false");
        assert_eq!(shown(2, Err("checksum")), "rejected(checksum) tail=true");
    }

    /// The flipped section truncated to a prefix of what it held (to nothing
    /// for a flip in its first page) passes, whether a later section follows
    /// it or it is the journal's last.
    #[test]
    fn a_prefix_of_the_flipped_section_passes_before_and_at_the_tail() {
        for (flipped, after) in [
            (0, held_at(&[0, 3, 4, 5])),
            (0, held_at(&[3, 4, 5])),
            (1, held_at(&[0, 1, 2, 5])),
            (1, held_at(&[0, 1, 2, 3, 5])),
        ] {
            let len = after.len();
            assert_eq!(judge(flipped, after), kept(len, false), "{flipped}");
        }
        assert_eq!(judge(2, held_at(&[0, 1, 2, 3, 4])), kept(5, true));
    }

    #[test]
    fn an_out_of_order_replay_diverges() {
        assert_eq!(judge(0, held()), kept(6, false));
        assert_eq!(
            judge(0, held_at(&[0, 2, 1, 3, 4, 5])),
            Err(JournalFlipDivergence::OutOfOrder {
                section: 0,
                offset: 8,
                previous: (0, 16),
            })
        );
        assert_eq!(
            judge(0, held_at(&[3, 0, 4, 5])),
            Err(JournalFlipDivergence::OutOfOrder {
                section: 0,
                offset: 0,
                previous: (1, 0),
            })
        );
        assert_eq!(
            judge(0, held_at(&[0, 0, 3, 4, 5])),
            Err(JournalFlipDivergence::OutOfOrder {
                section: 0,
                offset: 0,
                previous: (0, 0),
            })
        );
    }

    #[test]
    fn a_loss_in_an_unflipped_section_diverges() {
        assert_eq!(judge(1, held()), kept(6, false));
        assert_eq!(
            judge(1, held_at(&[0, 1, 3, 4, 5])),
            Err(JournalFlipDivergence::ChangedSection {
                section: 0,
                replayed: 2,
                held: 3,
            })
        );
        assert_eq!(
            judge(1, held_at(&[0, 1, 2, 3, 4])),
            Err(JournalFlipDivergence::ChangedSection {
                section: 2,
                replayed: 0,
                held: 1,
            })
        );
        let mut changed = held();
        changed[5].2 = vec![9];
        assert_eq!(
            judge(1, changed),
            Err(JournalFlipDivergence::ChangedSection {
                section: 2,
                replayed: 1,
                held: 1,
            })
        );
    }

    /// A flipped section that skips or changes one of the records it held is
    /// no prefix of them, whether it keeps all of them or fewer.
    #[test]
    fn a_gap_or_a_change_inside_the_flipped_section_diverges() {
        assert_eq!(judge(0, held()), kept(6, false));
        assert_eq!(
            judge(0, held_at(&[0, 2, 3, 4, 5])),
            Err(JournalFlipDivergence::NotAPrefix {
                section: 0,
                replayed: 2,
                held: 3,
            })
        );
        let mut changed = held_at(&[0, 1, 3, 4, 5]);
        changed[1].2 = vec![9];
        assert_eq!(
            judge(0, changed),
            Err(JournalFlipDivergence::NotAPrefix {
                section: 0,
                replayed: 2,
                held: 3,
            })
        );
        let mut changed = held();
        changed[1].2 = vec![9];
        assert_eq!(
            judge(0, changed),
            Err(JournalFlipDivergence::NotAPrefix {
                section: 0,
                replayed: 3,
                held: 3,
            })
        );
    }

    #[test]
    fn a_section_that_held_no_record_diverges() {
        assert_eq!(judge(2, held()), kept(6, true));
        let mut after = held();
        after.push(record(3, 0));
        assert_eq!(
            judge(2, after),
            Err(JournalFlipDivergence::UnheldSection { section: 3 })
        );
    }

    /// A node's voter journal is the journal of its one Simplex engine or the
    /// journal of its engine of one epoch, and no other partition of it or of
    /// another node.
    #[test]
    fn a_voter_journal_is_the_journal_or_an_epoch_journal() {
        for partition in [
            "engine-2-simplex",
            "engine-2-simplex-e0",
            "engine-2-simplex-e14",
        ] {
            assert!(is_voter_journal("engine-2", partition), "{partition}");
        }
        for partition in [
            "engine-2",
            "engine-2-",
            "engine-20-simplex",
            "engine-1-simplex-e0",
            "engine-2-simplexe0",
            "engine-2-simplex-e",
            "engine-2-simplex-e1x",
            "engine-2-simplex-cache",
            "engine-2-application-metadata",
            "engine-2-cache-cache-0-verified-key",
        ] {
            assert!(!is_voter_journal("engine-2", partition), "{partition}");
        }
    }

    /// The node of the synthetic journal tests.
    const JOURNAL_NODE: &str = "engine-2";

    /// The voter journal partition of the synthetic journal tests.
    const JOURNAL: &str = "engine-2-simplex";

    /// The certification records the synthetic voter journal holds in each
    /// of its two sections: about six bytes each, so they fill more than two
    /// pages.
    const JOURNAL_RECORDS: u64 = 512;

    /// Writes [`JOURNAL_RECORDS`] certification records into each of sections
    /// 0 and 1 of the voter journal [`JOURNAL`], opened as the engine opens
    /// it, and syncs them.
    async fn write_journal(context: &deterministic::Context, scheme: &Scheme) {
        let writer = context.child("writer");
        let mut recovery = open_journal::<Digest>(&writer, scheme, JOURNAL)
            .await
            .expect("a new journal opens");
        while recovery.next().await.is_some() {}
        let mut journal = recovery.finish().expect("a new journal replays nothing");
        for section in 0..2 {
            for view in 0..JOURNAL_RECORDS {
                let round = Round::new(Epoch::zero(), View::new(section * JOURNAL_RECORDS + view));
                journal = journal
                    .append(section, &Artifact::Certification(round, true))
                    .await
                    .expect("the append succeeds")
                    .0;
            }
        }
        journal.sync_all().await.expect("the sync succeeds");
    }

    /// Writes the synthetic voter journal and flips one bit of it with the
    /// replay judged ([`flip_judged`]), reading it with the engine's reader;
    /// returns the flip.
    fn flip_synthetic_journal() -> Option<Flip> {
        deterministic::Runner::default().start(|mut context| async move {
            let scheme = commonware_consensus::simplex::mocks::scheme::fixture_with::<
                false,
                true,
                true,
                _,
            >(&mut context, NAMESPACE, NUM_IDENTITIES)
            .schemes
            .remove(2);
            write_journal(&context, &scheme).await;
            let controller = controller(&[3; 16]);
            flip_judged(
                &context,
                &[Partition::sliced(JOURNAL, PAGE_SIZE)],
                JOURNAL_NODE,
                &controller,
                0,
                async |journal, read| {
                    read_journal::<Digest>(&context, &scheme, journal, read).await
                },
            )
            .await
        })
    }

    /// A flip in a non-final page of a synthetic voter journal of two
    /// sections, read with the engine's reader: the replay after it is one
    /// the journal's recovery may return, and the judged flip passes.
    #[test]
    fn a_flipped_voter_journal_replays_what_its_recovery_may_return() {
        let flip = flip_synthetic_journal().expect("each section has more than one page");
        assert_eq!(flip.partition, JOURNAL);
    }

    /// The control of the judged flip: when the read before the flip holds a
    /// record of a section the flip did not change, which the replay after it
    /// lacks, the flip fails with [`FLIP_DIVERGED`].
    #[test]
    fn a_lost_record_of_an_unflipped_journal_section_fails_the_flip() {
        let _planted = seams::plant(seams::Plant::FlipLosesUnflippedRecord);
        let message = runner::failure(flip_synthetic_journal);
        assert!(message.starts_with(FLIP_DIVERGED), "{message}");
    }

    fn readback(after: &[JournalRecord]) -> Result<JournalReadback, JournalReadbackDivergence> {
        judge_journal_readback(&held(), after)
    }

    /// A read-back that keeps the ground truth, appends to its newest section
    /// and in later sections, or prunes its oldest sections, passes; an empty
    /// ground truth takes any read-back in order.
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

    /// A read-back that returns nothing in the newest section the ground
    /// truth held or above diverges, as does one with a hole above its oldest
    /// section.
    #[test]
    fn a_readback_without_the_newest_section_or_with_a_hole_diverges() {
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
        assert_eq!(
            readback(&held_at(&[0, 1, 2, 5])),
            Err(JournalReadbackDivergence::Hole {
                section: 1,
                oldest: 0,
            })
        );
    }

    /// A section of the ground truth that returns a changed, moved or missing
    /// record diverges; records out of order diverge.
    #[test]
    fn a_readback_that_changes_a_held_record_diverges() {
        let mut changed = held();
        changed[1].2[0] ^= 1;
        let mut moved = held();
        moved[1].1 = 9;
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
            readback(&held_at(&[0, 2, 1, 3, 4, 5])),
            Err(JournalReadbackDivergence::OutOfOrder {
                section: 0,
                offset: 8,
                previous: (0, 16),
            })
        );
    }

    /// The raw read of a journal returns each record's stored bytes at its
    /// section and offset, whatever type wrote it; a partition without blobs
    /// reads as empty.
    #[test]
    fn a_raw_read_returns_the_stored_bytes_of_every_record() {
        deterministic::Runner::default().start(|context| async move {
            let config = JournalConfig {
                partition: "journal".to_string(),
                compression: None,
                codec_config: ((0..=64).into(), ()),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: IO_BUFFER_SIZE,
                replay_buffer: IO_BUFFER_SIZE,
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
                written.push((section, offset, item.encode().to_vec()));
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

    /// A run of the database-restart target on `database`, pruned when
    /// `pruned`, under a restart plan on identity 2 at the first restart, at a
    /// rate of 100%, with `plant` planted: what it measured and the read-back
    /// outcomes it recorded.
    fn restart_plan_run(
        database: crate::stateful::DatabaseKind,
        pruned: bool,
        plant: Option<seams::Plant>,
    ) -> (runner::RunReport, Vec<String>) {
        use crate::stateful::{
            db_restarts,
            knobs::{self, ClusterSettings},
        };
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant.map(seams::plant);
        let plan = StorageIoPlan::from_bytes([first(7, 0, 2), 6]);
        let report = db_restarts::run_with_plan(db_restarts_input(database, pruned), plan);
        (report, seams::take_readbacks())
    }

    /// The input of the database-restart target on `database`, pruned when
    /// `pruned`: three heights, terms of one view and two restarts.
    fn db_restarts_input(
        database: crate::stateful::DatabaseKind,
        pruned: bool,
    ) -> crate::stateful::StatefulDbRestartsFuzzInput {
        use crate::stateful::{PruneControls, StatefulDbRestartsFuzzInput};
        use commonware_consensus::types::TermLength;
        StatefulDbRestartsFuzzInput {
            database,
            required_heights: 3,
            term_length: TermLength::new(commonware_utils::NZU32!(1)),
            restarts: 2,
            prune: pruned.then_some(PruneControls {
                maintenance_interval: 1,
                retained_marshal_blocks: 1,
                retained_qmdb_blocks: 0,
            }),
            raw_bytes: (0..96u8)
                .map(|byte| byte.wrapping_mul(31).wrapping_add(5))
                .collect(),
        }
    }

    /// A run of the database-restart target on the unpruned `any` database
    /// under a bit flip plan of bit select `bit` on identity 2 at the first
    /// restart, with `plant` planted: what it measured and what the plan did.
    fn flip_plan_run(bit: u8, plant: Option<seams::Plant>) -> (runner::RunReport, seams::Summary) {
        use crate::stateful::{
            DatabaseKind, db_restarts,
            knobs::{self, ClusterSettings},
        };
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant.map(seams::plant);
        let plan = StorageIoPlan::from_bytes([first(6, 0, 2), second(6, 0, bit)]);
        assert_eq!((plan.mode, plan.bit), (StorageIoMode::Bitflip, bit));
        let report = db_restarts::run_with_plan(db_restarts_input(DatabaseKind::Any, false), plan);
        let summary = seams::last().expect("a planned run records what its plan did");
        (report, summary)
    }

    /// A bit flip plan of bit select `0` or `1` repeats: two runs of one input
    /// measure the same and flip the same bits.
    #[test]
    fn bit_flip_plans_repeat() {
        for bit in [0, 1] {
            let run = || flip_plan_run(bit, None);
            assert_eq!(run(), run(), "bit select {bit}");
        }
    }

    /// Under a planted metadata store whose copies both hold an entry, a bit
    /// flip plan of bit select `1` or `3` flips both of its copies, and the
    /// run repeats.
    #[test]
    fn a_bit_flip_plan_flips_both_copies_of_a_planted_store() {
        for bit in [1, 3] {
            let _planted = seams::plant_metadata_store();
            let run = || flip_plan_run(bit, None);
            let (report, summary) = run();
            let flip = summary.flipped.as_ref().expect("the planted store flips");
            assert_eq!(
                flip.partition,
                format!("engine-2{}", seams::METADATA_STORE_INFIX)
            );
            assert_eq!(flip.mask, 1 << bit);
            assert!(flip.other_copy.is_some(), "{flip:?}");
            assert_eq!(run(), (report, summary), "bit select {bit}");
        }
    }

    /// The control of the stray-panic check on a flip of both copies: under a
    /// bit flip plan of bit select `1` whose flip lands in a planted metadata
    /// store, a task of the victim that panics on an unrelated assertion at
    /// the next event boundary fails the run, since the flip excuses only a
    /// corruption error.
    #[test]
    fn an_unrelated_victim_panic_after_a_flip_of_both_copies_fails_the_run() {
        let _planted = seams::plant_metadata_store();
        let message =
            runner::failure(|| flip_plan_run(1, Some(seams::Plant::UnrelatedVictimPanic)));
        assert!(message.starts_with(STRAY_PANIC), "{message}");
    }

    /// A restart plan's run reads the victim's voter journal back once after
    /// the faulty incarnation's crash, keeps a ground truth that holds
    /// records, measures every check and repeats, on the `any`, immutable
    /// standard and immutable compact databases, with the faulty incarnation
    /// stopped by a failure or meeting none.
    #[test]
    fn restart_plans_read_the_journal_back_and_repeat() {
        use crate::stateful::DatabaseKind;
        for database in [
            DatabaseKind::Any,
            DatabaseKind::ImmutableStandard,
            DatabaseKind::ImmutableCompact,
        ] {
            for plant in [None, Some(seams::Plant::NoRestartFailure)] {
                let (report, readbacks) = restart_plan_run(database, true, plant);
                assert!(report.measured(), "{database:?} {plant:?}: {report}");
                assert!(
                    readbacks.len() == 1
                        && readbacks[0].starts_with("held=")
                        && !readbacks[0].starts_with("held=0 "),
                    "{database:?} {plant:?}: {readbacks:?}"
                );
                assert_eq!(
                    (report, readbacks),
                    restart_plan_run(database, true, plant),
                    "{database:?} {plant:?}"
                );
            }
        }
    }

    /// A read-back that fails after the faulty incarnation's crash leaves the
    /// victim down and unwatched, and the other three nodes pass every check:
    /// on an unpruned run, I16 watches them.
    #[test]
    fn a_failed_readback_leaves_the_victim_down() {
        let run = || {
            restart_plan_run(
                crate::stateful::DatabaseKind::Any,
                false,
                Some(seams::Plant::ReadbackFails),
            )
        };
        let (report, readbacks) = run();
        assert_eq!(readbacks, ["failed: a planted read failure"]);
        assert_eq!(
            seams::last().and_then(|summary| summary.down),
            Some(2),
            "{report}"
        );
        assert!(report.measured(), "{report}");
        assert!(
            matches!(
                report.liveness,
                crate::stateful::liveness::LivenessOutcome::Checked { watched: 3, .. }
            ),
            "{report}"
        );
        assert_eq!(run(), (report, readbacks));
    }

    /// The message of the run of [`restart_plan_run`] with `plant`, which
    /// must fail.
    fn restart_plan_failure(plant: seams::Plant) -> String {
        runner::failure(|| restart_plan_run(crate::stateful::DatabaseKind::Any, true, Some(plant)))
    }

    /// The control of the read-back check: a record of the ground truth that
    /// returns changed fails the run.
    #[test]
    fn a_readback_that_changes_a_held_record_fails_the_run() {
        let message = restart_plan_failure(seams::Plant::ReadbackChangesRecord);
        assert!(message.starts_with(READBACK_DIVERGED), "{message}");
    }

    /// The control of the read-back check on storage: a voter journal whose
    /// blobs are all removed after the faulty incarnation's crash reads back
    /// as empty, and the run fails.
    #[test]
    fn a_readback_of_a_removed_journal_fails_the_run() {
        let message = restart_plan_failure(seams::Plant::ReadbackLosesJournal);
        assert!(message.starts_with(READBACK_DIVERGED), "{message}");
    }

    /// The control of the panic filter in the faulty incarnation: a task of
    /// the victim that panics on an unrelated assertion inside the restart
    /// window fails the run.
    #[test]
    fn an_unrelated_victim_panic_in_the_faulty_window_fails_the_run() {
        let message = restart_plan_failure(seams::Plant::UnrelatedInFaultyWindow);
        assert!(
            message.starts_with(STRAY_PANIC) && message.contains(seams::UNRELATED_ASSERTION),
            "{message}"
        );
    }
}
