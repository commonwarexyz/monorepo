//! Crashes of one node, inside a running runtime, that tear its unsynced writes.
//!
//! The deterministic runtime decides what an unsynced write leaves behind only when a whole
//! runtime crashes ([`crate::torn_crash`]). A driver that crashes one node aborts that node's
//! tasks instead: their blobs are dropped, and the next open of each blob keeps or discards the
//! unsynced writes and resizes of the dropped open whole (`FaultConfig::reopen_flush_rate`),
//! never torn. A storage wrapper alone cannot change that, because nothing tells it that the
//! tasks were aborted. A single-node tear therefore has two parts.
//!
//! 1. Recording. Inside a [`scope`], [`TornShadowContext`] keeps a shadow of each blob it opens:
//!    the bytes the blob held when it opened (its durable image) and, in completion order, every
//!    write and resize that completed since. A completed [`Blob::sync`] folds every operation
//!    that completed before the sync began into the durable image. A write with
//!    [`WriteOptions::SYNC`] stays in order beside the others, marked synced, and retires every
//!    earlier unsynced write whose whole range it covers, as the runtime retires covered write
//!    debt; synced writes with no unsynced operation before them fold into the durable image.
//!    Outside a scope the wrapper forwards every call.
//! 2. Materialization. After a driver aborted a node's tasks and awaited their handles, and
//!    before anything opens the node's storage again, it calls [`tear_partition`]. For each blob
//!    of the node whose shadow holds an unsynced operation, that computes a crash image with a
//!    [`TearPlan`] ([`apply_tear_plan`]), opens the blob on the raw runtime context, writes the
//!    image and syncs it, so the next open finds exactly that image, whatever the reopen rate.
//!
//! A driver whose syncs suspend puts [`crate::yielding_sync::YieldingSyncContext`] outside this
//! wrapper. A synced write then reaches the shadow first unsynced and only after its wait synced,
//! and a sync reaches it only after its wait, so an abort in a wait leaves those operations
//! unsynced in the shadow, and the tear can cut them.
//!
//! The crash image follows the runtime's own crash model: a synced write keeps all of its bytes,
//! a torn plan keeps a prefix or a subset of each unsynced write and leaves every other byte as it
//! was, and keeps each unsynced resize at a drawn rate (only the weights of prefix lengths differ:
//! a prefix cut is uniform, see [`apply_tear_plan`]); a whole plan keeps every unsynced
//! operation, as a flushing reopen does; a clean plan keeps no unsynced operation. A torn plan in
//! [`TearWriteMode::Garbage`] goes beyond that model, as a disk that tears a sector can: it keeps a
//! prefix of each unsynced write and writes random bytes at the other positions the write changes.
//! A byte the write resubmits unchanged keeps its value, so the synced prefix of a page that the
//! paged journal writer rewrites survives the tear.
//! A write still in flight at the abort never completed, so the shadow has no record of it. A tear
//! that rewrites its blob loses it; a blob with no recorded unsynced operation is not rewritten,
//! and the runtime settles such a write at the next open, keeping or discarding it whole.
//!
//! The shadow orders operations by completion. That is the order in which they took effect only
//! when one task writes a blob in sequence, as the paged journal writer does: the runtime lets
//! concurrent writes to one blob land in any order.

use crate::{JOURNAL_RELEASE_PASSES, reach, torn_crash::CLEAN_CRASH_ODDS};
use commonware_runtime::{
    Blob, BlobVersion, Clock, Error, Handle, IoBufs, IoBufsMut, Metrics, Name, ReadOptions,
    Spawner, Storage, Supervisor, WriteOptions, deterministic, reschedule,
    signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use commonware_utils::{Probability, sync::Mutex};
use rand::{Rng, RngExt as _, TryCryptoRng, TryRng};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    future::Future,
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Tag a driver XORs over the bytes it derives its tear plans from, so the plan stream does not
/// repeat the runtime's random stream or another tagged stream drawn from the same bytes.
pub const TEAR_TAG: u8 = 0xb6;

/// One in this many tear plans keeps every unsynced write and resize whole, as a reopen that
/// flushes the dropped open's operations does. With [`CLEAN_CRASH_ODDS`] the rest are torn.
pub const WHOLE_CRASH_ODDS: u8 = 4;

/// Longest simulated time [`wait_for_unsynced`] waits for an unsynced operation.
pub const UNSYNCED_WAIT: Duration = Duration::from_millis(250);

/// A blob: its partition and its name.
pub type BlobKey = (String, Vec<u8>);

/// An operation that completed on a blob after its durable image was taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingOp {
    /// A write without [`WriteOptions::SYNC`]: a crash keeps all, part or none of its bytes.
    UnsyncedWrite { offset: u64, bytes: Vec<u8> },
    /// A write with [`WriteOptions::SYNC`]: a crash keeps all of its bytes. It is no barrier for
    /// earlier operations.
    SyncedWrite { offset: u64, bytes: Vec<u8> },
    /// A resize: a crash keeps it or loses it.
    UnsyncedResize { len: u64 },
}

impl PendingOp {
    const fn is_unsynced(&self) -> bool {
        !matches!(self, Self::SyncedWrite { .. })
    }
}

/// The shadow of one open of a blob.
struct BlobShadow {
    /// Names this open; a handle of an earlier open of the same blob records nothing here.
    id: u64,
    version: BlobVersion,
    /// The bytes the blob held when it opened, with every synced operation folded in.
    durable: Vec<u8>,
    /// Operations since, by completion sequence number.
    pending: Vec<(u64, PendingOp)>,
}

impl BlobShadow {
    fn has_unsynced(&self) -> bool {
        self.pending.iter().any(|(_, op)| op.is_unsynced())
    }

    /// Appends `op`. A synced write first retires every earlier unsynced write whose whole range
    /// it covers: it lands after them, so no crash image keeps a byte of theirs. The synced writes
    /// at the head of the pending operations then fold into the durable image, since every crash
    /// image applies them first. Neither step changes which images a plan can produce.
    fn push(&mut self, seq: u64, op: PendingOp) {
        if let PendingOp::SyncedWrite { offset, bytes } = &op {
            let (start, end) = (*offset, offset + bytes.len() as u64);
            self.pending.retain(|(_, earlier)| match earlier {
                PendingOp::UnsyncedWrite { offset, bytes } => {
                    *offset < start || offset + bytes.len() as u64 > end
                }
                _ => true,
            });
        }
        self.pending.push((seq, op));
        let head = self
            .pending
            .iter()
            .take_while(|(_, op)| !op.is_unsynced())
            .count();
        for (_, op) in self.pending.drain(..head) {
            apply(&mut self.durable, &op);
        }
    }
}

#[derive(Default)]
struct ShadowState {
    next_seq: u64,
    next_id: u64,
    blobs: BTreeMap<BlobKey, BlobShadow>,
    /// Planted fault of [`ShadowStorage::forget_syncs`].
    forgetful: bool,
}

/// The shadows of every blob opened through the [`TornShadowContext`]s that share it.
#[derive(Clone, Default)]
pub struct ShadowStorage {
    state: Arc<Mutex<ShadowState>>,
}

impl ShadowStorage {
    /// Whether a blob of `partition` holds a write or resize that no sync covers.
    pub fn has_unsynced(&self, partition: &str) -> bool {
        self.has_unsynced_matching(|candidate| candidate == partition)
    }

    /// Whether a blob of a partition `matches` accepts holds a write or resize that no sync
    /// covers.
    pub fn has_unsynced_matching(&self, matches: impl Fn(&str) -> bool) -> bool {
        self.state
            .lock()
            .blobs
            .iter()
            .any(|((partition, _), blob)| matches(partition) && blob.has_unsynced())
    }

    /// Forgets the shadow of every blob of `partition`: a driver that restarts a node without a
    /// tear calls it, since the restart's own opens on the raw runtime settle what the shadows
    /// hold as unsynced, and a later tear must not rewrite a blob from them. The next open
    /// through a [`TornShadowContext`] starts a new shadow.
    pub fn forget(&self, partition: &str) {
        self.remove(partition, None);
    }

    /// Forgets every shadow, for a run on a new runtime that reuses this storage, and clears the
    /// planted fault of [`Self::forget_syncs`].
    pub fn reset(&self) {
        *self.state.lock() = ShadowState::default();
    }

    /// Plants a fault until [`Self::reset`]: a synced write is recorded unsynced and a sync folds
    /// nothing, so a tear treats every write since an open as unsynced. Only planted-fault
    /// controls use it.
    #[doc(hidden)]
    pub fn forget_syncs(&self) {
        self.state.lock().forgetful = true;
    }

    /// Starts the shadow of a new open of `key`, replacing any earlier one: the bytes an open
    /// reads are durable, since the open settled what the earlier open left unsynced.
    fn open(&self, key: BlobKey, version: BlobVersion, durable: Vec<u8>) -> u64 {
        let mut state = self.state.lock();
        let id = state.next_id;
        state.next_id += 1;
        state.blobs.insert(
            key,
            BlobShadow {
                id,
                version,
                durable,
                pending: Vec::new(),
            },
        );
        id
    }

    /// Appends `op` to open `id` of `key`. A handle of an open that a removal or a later open
    /// replaced records nothing.
    fn record(&self, key: &BlobKey, id: u64, op: PendingOp) {
        let mut state = self.state.lock();
        let seq = state.next_seq;
        state.next_seq += 1;
        let op = match op {
            PendingOp::SyncedWrite { offset, bytes } if state.forgetful => {
                PendingOp::UnsyncedWrite { offset, bytes }
            }
            op => op,
        };
        if let Some(blob) = state.blobs.get_mut(key).filter(|blob| blob.id == id) {
            blob.push(seq, op);
        }
    }

    /// The sequence number the next completed operation gets.
    fn watermark(&self) -> u64 {
        self.state.lock().next_seq
    }

    /// Folds every operation of open `id` of `key` that completed before `watermark` into its
    /// durable image.
    fn commit(&self, key: &BlobKey, id: u64, watermark: u64) {
        let mut state = self.state.lock();
        if state.forgetful {
            return;
        }
        let Some(blob) = state.blobs.get_mut(key).filter(|blob| blob.id == id) else {
            return;
        };
        let covered = blob
            .pending
            .iter()
            .take_while(|(seq, _)| *seq < watermark)
            .count();
        for (_, op) in blob.pending.drain(..covered) {
            apply(&mut blob.durable, &op);
        }
    }

    /// Forgets the shadow of blob `name` of `partition`, or of every blob of `partition`.
    fn remove(&self, partition: &str, name: Option<&[u8]>) {
        let mut state = self.state.lock();
        match name {
            Some(name) => {
                state.blobs.remove(&(partition.to_owned(), name.to_vec()));
            }
            None => state
                .blobs
                .retain(|(candidate, _), _| candidate != partition),
        }
    }

    /// Forgets the shadow of every blob of a partition `matches` accepts, and returns those that
    /// held an unsynced operation, in key order.
    fn take_matching(&self, matches: &impl Fn(&str) -> bool) -> Vec<(BlobKey, BlobShadow)> {
        let mut state = self.state.lock();
        let keys: Vec<BlobKey> = state
            .blobs
            .keys()
            .filter(|(partition, _)| matches(partition))
            .cloned()
            .collect();
        keys.into_iter()
            .filter_map(|key| {
                let blob = state.blobs.remove(&key)?;
                blob.has_unsynced().then_some((key, blob))
            })
            .collect()
    }
}

thread_local! {
    static SHADOW: RefCell<Option<ShadowStorage>> = const { RefCell::new(None) };
}

/// The shadow storage of the [`scope`] in force on this thread, if any.
pub fn current() -> Option<ShadowStorage> {
    SHADOW.with_borrow(Clone::clone)
}

/// Installs a fresh [`ShadowStorage`] as [`current`] on this thread until the returned guard
/// drops. The guard restores the previous value, also when the thread unwinds.
#[must_use = "the scope ends when the guard drops"]
pub fn scope() -> Scope {
    let previous = SHADOW.with_borrow_mut(|shadow| shadow.replace(ShadowStorage::default()));
    Scope { previous }
}

/// Guard of [`scope`]: restores the previous shadow storage on drop.
pub struct Scope {
    previous: Option<ShadowStorage>,
}

impl Drop for Scope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        SHADOW.with_borrow_mut(|shadow| *shadow = previous);
    }
}

/// What tears on this thread did so far, for diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Tears that rewrote at least one blob.
    pub tears: u64,
    /// Of those, tears that lost an unsynced operation, in part or whole, of at least one blob,
    /// under a clean plan as well as a torn one.
    pub lost: u64,
    /// Of those, tears that left at least one blob neither clean nor whole: an image no reopen
    /// leaves.
    pub partial: u64,
    /// Of those, tears that left a random byte in at least one blob
    /// ([`TearWriteMode::Garbage`]).
    pub garbage: u64,
}

thread_local! {
    static COUNTERS: Cell<Counters> = const {
        Cell::new(Counters {
            tears: 0,
            lost: 0,
            partial: 0,
            garbage: 0,
        })
    };
}

/// The [`Counters`] of this thread.
pub fn counters() -> Counters {
    COUNTERS.with(Cell::get)
}

/// What a torn plan leaves of an unsynced write that it does not keep whole, below
/// [`TearPlan::retention`] 100 (see [`apply_tear_plan`]). At retention 0, `Prefix` and `Subset`
/// keep nothing and change nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TearWriteMode {
    /// Keeps `bytes[..kept]`, with `kept` uniform in `0..=len`. Every other byte of the blob keeps
    /// its value.
    Prefix,
    /// Keeps each byte at the retention. Every other byte of the blob keeps its value.
    Subset,
    /// Keeps `bytes[..kept]`, with `kept` drawn as for [`Self::Prefix`], and writes a random byte
    /// at each other position the write changes: a position past the end of the blob, or one
    /// whose byte differs from the submitted one. A random byte differs from both the byte it
    /// replaces and the submitted one. A byte the write resubmits unchanged keeps its value. At
    /// retention 0 nothing is kept and every changed position gets a random byte.
    Garbage,
}

/// The plan of one single-node crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TearPlan {
    /// Whether unsynced operations may survive; when off, the crash loses every one of them.
    pub torn: bool,
    /// What a torn plan leaves of an unsynced write that it does not keep whole.
    pub mode: TearWriteMode,
    /// In percent: 0 keeps no byte of an unsynced write and 100 keeps all of them; in between, the
    /// chance that a byte is kept in `Subset` mode (a prefix cut ignores the value).
    pub retention: u8,
    /// The chance, in percent, that an unsynced resize is kept.
    pub resize_retention: u8,
    /// Whether the driver first waits for an unsynced operation ([`wait_for_unsynced`]).
    pub target_unsynced: bool,
}

impl TearPlan {
    /// Draws a plan: clean with odds 1 in [`CLEAN_CRASH_ODDS`] (no retention), whole with odds 1
    /// in [`WHOLE_CRASH_ODDS`] (both retentions 100), torn otherwise (any retentions); a mode,
    /// `Prefix`, `Subset` or `Garbage` with odds 1 in 3 each; and a wait for an unsynced operation
    /// half of the time.
    pub fn draw(rng: &mut impl Rng) -> Self {
        let (torn, retention, resize_retention) =
            match CrashClass::of(rng.random_range(0..CrashClass::DRAWS)) {
                CrashClass::Clean => (false, 0, 0),
                CrashClass::Whole => (true, 100, 100),
                CrashClass::Torn => (
                    true,
                    rng.random_range(0..=100u8),
                    rng.random_range(0..=100u8),
                ),
            };
        let mode = match rng.random_range(0..3u8) {
            0 => TearWriteMode::Prefix,
            1 => TearWriteMode::Subset,
            _ => TearWriteMode::Garbage,
        };
        Self {
            torn,
            mode,
            retention,
            resize_retention,
            target_unsynced: rng.random_range(0..2u8) == 0,
        }
    }
}

/// The class of a crash: what it keeps of the unsynced operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrashClass {
    /// Nothing.
    Clean,
    /// Everything.
    Whole,
    /// What the retentions select.
    Torn,
}

impl CrashClass {
    /// Number of equally likely draws [`Self::of`] maps.
    const DRAWS: u16 = CLEAN_CRASH_ODDS as u16 * WHOLE_CRASH_ODDS as u16;

    /// The class of draw `draw` in `0..DRAWS`: clean for 1 in [`CLEAN_CRASH_ODDS`] draws, whole
    /// for 1 in [`WHOLE_CRASH_ODDS`], torn for the rest.
    const fn of(draw: u16) -> Self {
        if draw < WHOLE_CRASH_ODDS as u16 {
            Self::Clean
        } else if draw < WHOLE_CRASH_ODDS as u16 + CLEAN_CRASH_ODDS as u16 {
            Self::Whole
        } else {
            Self::Torn
        }
    }
}

fn percent(value: u8) -> Probability {
    Probability::new(u64::from(value), 100).expect("a percentage is a probability")
}

fn index(offset: u64) -> usize {
    usize::try_from(offset).expect("a shadowed blob fits in memory")
}

/// Writes `bytes[i]` at `offset + i` for every `i` that `kept` accepts, extending `image` with
/// zeros up to the last byte written.
fn overlay(image: &mut Vec<u8>, offset: u64, bytes: &[u8], kept: impl Fn(usize) -> bool) {
    let offset = index(offset);
    let Some(last) = (0..bytes.len()).rev().find(|i| kept(*i)) else {
        return;
    };
    if image.len() < offset + last + 1 {
        image.resize(offset + last + 1, 0);
    }
    for (i, byte) in bytes[..=last].iter().enumerate() {
        if kept(i) {
            image[offset + i] = *byte;
        }
    }
}

/// Applies `op` to `image` whole.
fn apply(image: &mut Vec<u8>, op: &PendingOp) {
    match op {
        PendingOp::UnsyncedWrite { offset, bytes } | PendingOp::SyncedWrite { offset, bytes } => {
            overlay(image, *offset, bytes, |_| true)
        }
        PendingOp::UnsyncedResize { len } => image.resize(index(*len), 0),
    }
}

/// `durable` with the synced writes of `pending` applied and, when `unsynced`, every other
/// operation applied whole as well.
fn settle(durable: &[u8], pending: &[PendingOp], unsynced: bool) -> Vec<u8> {
    let mut image = durable.to_vec();
    for op in pending.iter().filter(|op| unsynced || !op.is_unsynced()) {
        apply(&mut image, op);
    }
    image
}

/// Which bytes of a `len`-byte unsynced write a crash keeps, for a retention strictly between 0
/// and 100 (`rate`).
///
/// `Subset` keeps each byte at `rate`, as the runtime does. `Prefix` and `Garbage` keep
/// `bytes[..kept]` with `kept` uniform in `0..=len`. The runtime keeps leading bytes while each
/// draw at the rate succeeds, a short run (about 19 bytes at 95%), and a paged writer rewrites a
/// partial page from its start, so such a run lies inside bytes that are durable already and
/// leaves the clean image. A uniform cut gives every prefix length the same weight; each is an
/// image the runtime's model can produce.
fn retained(len: usize, mode: TearWriteMode, rate: Probability, rng: &mut impl Rng) -> Vec<bool> {
    match mode {
        TearWriteMode::Prefix | TearWriteMode::Garbage => {
            let kept = rng.random_range(0..=len);
            let mut positions = vec![false; len];
            positions[..kept].fill(true);
            positions
        }
        TearWriteMode::Subset => (0..len).map(|_| rate.sample(rng)).collect(),
    }
}

/// A random byte that differs from `a` and from `b`.
fn random_byte(a: u8, b: u8, rng: &mut impl Rng) -> u8 {
    let (low, high) = (a.min(b), a.max(b));
    let excluded = if low == high { 1 } else { 2 };
    let mut byte = rng.random_range(0..=u8::MAX - excluded);
    if byte >= low {
        byte += 1;
    }
    if low != high && byte >= high {
        byte += 1;
    }
    byte
}

/// Writes `bytes[i]` at `offset + i` for every `i` that `kept` holds, and a random byte at every
/// other position the write changes: one at or past the end of `image`, or one whose byte differs
/// from `bytes[i]`. The random byte differs from the byte it replaces (zero past the end) and
/// from `bytes[i]`. A position the write resubmits unchanged keeps its byte. Extends `image` with
/// zeros up to the last byte written. Marks in `random` each position that now holds a random
/// byte and clears the mark of every other position the write covers.
fn garble(
    image: &mut Vec<u8>,
    random: &mut Vec<bool>,
    offset: u64,
    bytes: &[u8],
    kept: &[bool],
    rng: &mut impl Rng,
) {
    let offset = index(offset);
    for (i, byte) in bytes.iter().enumerate() {
        let at = offset + i;
        let earlier = image.get(at).copied();
        let garbled = !kept[i] && earlier != Some(*byte);
        if image.len() <= at {
            image.resize(at + 1, 0);
        }
        image[at] = if garbled {
            random_byte(earlier.unwrap_or(0), *byte, rng)
        } else {
            *byte
        };
        if garbled {
            if random.len() <= at {
                random.resize(at + 1, false);
            }
            random[at] = true;
        } else if let Some(mark) = random.get_mut(at) {
            *mark = false;
        }
    }
}

/// Clears the marks of `random` at the `len` positions from `offset`, which a write covers whole.
fn cover(random: &mut [bool], offset: u64, len: usize) {
    let start = index(offset).min(random.len());
    let end = index(offset).saturating_add(len).min(random.len());
    random[start..end].fill(false);
}

/// The bytes a blob holds after a crash under `plan`, given its durable image and the
/// operations that completed since, in order.
///
/// A synced write keeps all of its bytes. Under a torn plan, an unsynced write keeps no byte at
/// [`TearPlan::retention`] 0, all at 100, and otherwise a uniformly drawn prefix (`Prefix`,
/// `Garbage`) or each byte at the retention (`Subset`). `Prefix` and `Subset` extend the image only
/// up to the last kept byte and change no byte they do not keep. `Garbage`, at retention 0 too,
/// writes a random byte at each position the write changes and does not keep (see
/// [`TearWriteMode::Garbage`]). An unsynced resize is kept at [`TearPlan::resize_retention`]. A
/// clean plan keeps no unsynced operation. No byte outside a write the plan applies changes.
/// Operations land in order, so a later synced write covers what an earlier unsynced one left,
/// random bytes included.
pub fn apply_tear_plan(
    durable: &[u8],
    pending: &[PendingOp],
    plan: &TearPlan,
    rng: &mut impl Rng,
) -> Vec<u8> {
    crash_image(durable, pending, plan, rng).0
}

/// The image of [`apply_tear_plan`], and whether it holds a random byte of a `Garbage` write that
/// no later write covers and no later resize cuts off.
fn crash_image(
    durable: &[u8],
    pending: &[PendingOp],
    plan: &TearPlan,
    rng: &mut impl Rng,
) -> (Vec<u8>, bool) {
    let retention = percent(plan.retention);
    let resize_retention = percent(plan.resize_retention);
    let garbage = plan.mode == TearWriteMode::Garbage;
    let mut image = durable.to_vec();
    // The positions of `image` that hold a random byte; a position past its end holds none.
    let mut random = Vec::new();
    for op in pending {
        match op {
            PendingOp::SyncedWrite { offset, bytes } => {
                apply(&mut image, op);
                cover(&mut random, *offset, bytes.len());
            }
            PendingOp::UnsyncedWrite { offset, bytes } => {
                if !plan.torn || (plan.retention == 0 && !garbage) || bytes.is_empty() {
                    continue;
                }
                if plan.retention == 100 {
                    apply(&mut image, op);
                    cover(&mut random, *offset, bytes.len());
                    continue;
                }
                let kept = if plan.retention == 0 {
                    vec![false; bytes.len()]
                } else {
                    retained(bytes.len(), plan.mode, retention, rng)
                };
                if garbage {
                    garble(&mut image, &mut random, *offset, bytes, &kept, rng);
                } else {
                    overlay(&mut image, *offset, bytes, |i| kept[i]);
                }
            }
            PendingOp::UnsyncedResize { len } => {
                if plan.torn && (plan.resize_retention == 100 || resize_retention.sample(rng)) {
                    apply(&mut image, op);
                    random.truncate(index(*len));
                }
            }
        }
    }
    let garbled = random.contains(&true);
    (image, garbled)
}

/// What one tear did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TearOutcome {
    /// Blobs that held an unsynced operation and were rewritten.
    pub blobs: usize,
    /// Of those, blobs whose image lost an unsynced operation, in part or whole, under a clean
    /// plan as well as a torn one.
    pub lost: usize,
    /// Of those, blobs whose image is neither the clean nor the whole one: it kept part of the
    /// unsynced bytes or operations, an image no reopen leaves. With one unsynced operation
    /// pending, that is a torn write; with several, it may also be a resize kept and another lost.
    pub partial: usize,
    /// Of those, blobs whose image holds a random byte ([`TearWriteMode::Garbage`]) that no later
    /// write of the blob covers and no later resize cuts off.
    pub garbage: usize,
    /// Operations of the rewritten blobs settled by the tear.
    pub ops: usize,
}

/// Polls the executor one turn at a time until `shadow` holds an unsynced operation of
/// `partition` or [`UNSYNCED_WAIT`] of simulated time has passed, so a crash that follows lands
/// on work in flight when there is some. Every turn advances the deterministic clock by one
/// cycle.
pub async fn wait_for_unsynced(context: &impl Clock, shadow: &ShadowStorage, partition: &str) {
    let deadline = context.current() + UNSYNCED_WAIT;
    while !shadow.has_unsynced(partition) && context.current() < deadline {
        reschedule().await;
    }
}

/// [`tear_matching`] for the blobs of `partition`.
pub async fn tear_partition(
    context: &deterministic::Context,
    partition: &str,
    shadow: &ShadowStorage,
    plan: &TearPlan,
    rng: &mut impl Rng,
) -> TearOutcome {
    tear_matching(
        context,
        |candidate| candidate == partition,
        shadow,
        plan,
        rng,
    )
    .await
}

/// Crashes the blobs of every partition `matches` accepts under `plan`.
///
/// Call it on the raw runtime context, after every task that owned these blobs was aborted and
/// its handle awaited, and before anything opens them again. Each blob whose shadow holds an
/// unsynced operation is rewritten to [`apply_tear_plan`]'s image and synced; a blob whose
/// shadow outlived it (the storage no longer lists it) is skipped, so the tear never creates a
/// blob. The shadows of every blob of these partitions are then forgotten: the next open takes a
/// fresh one.
///
/// A blob a task of the aborted node still holds is opened again after one executor turn, at
/// most [`JOURNAL_RELEASE_PASSES`] times. Panics when it is still open after that, or when the
/// runtime fails an open, a scan, a write, a resize or a sync of the tear.
pub async fn tear_matching(
    context: &deterministic::Context,
    matches: impl Fn(&str) -> bool,
    shadow: &ShadowStorage,
    plan: &TearPlan,
    rng: &mut impl Rng,
) -> TearOutcome {
    let blobs = shadow.take_matching(&matches);
    let mut outcome = TearOutcome::default();
    let mut stored: BTreeMap<String, BTreeSet<Vec<u8>>> = BTreeMap::new();
    for ((partition, name), blob) in blobs {
        if !stored.contains_key(&partition) {
            let names = match context.scan(&partition).await {
                Ok(names) => names.into_iter().collect(),
                Err(Error::PartitionMissing(_)) => BTreeSet::new(),
                Err(error) => panic!("single-node tear: unable to scan {partition}: {error}"),
            };
            stored.insert(partition.clone(), names);
        }
        if !stored[&partition].contains(&name) {
            continue;
        }
        let pending: Vec<PendingOp> = blob.pending.into_iter().map(|(_, op)| op).collect();
        let (image, garbled) = crash_image(&blob.durable, &pending, plan, rng);
        rewrite(context, &partition, &name, blob.version, &image).await;
        outcome.blobs += 1;
        outcome.ops += pending.len();
        outcome.garbage += usize::from(garbled);
        if image != settle(&blob.durable, &pending, true) {
            outcome.lost += 1;
            if image != settle(&blob.durable, &pending, false) {
                outcome.partial += 1;
            }
        }
    }
    if outcome.blobs > 0 {
        COUNTERS.with(|counters| {
            let mut next = counters.get();
            next.tears += 1;
            next.lost += u64::from(outcome.lost > 0);
            next.partial += u64::from(outcome.partial > 0);
            next.garbage += u64::from(outcome.garbage > 0);
            counters.set(next);
        });
        if outcome.garbage > 0 {
            reach::record(reach::labels::fault::TORN_GARBAGE);
        }
    }
    outcome
}

/// Makes `image` the durable content of blob `name` of `partition`.
async fn rewrite(
    context: &deterministic::Context,
    partition: &str,
    name: &[u8],
    version: BlobVersion,
    image: &[u8],
) {
    let mut passes = 0;
    let blob = loop {
        match context
            .open_versioned(partition, name, version..=version)
            .await
        {
            Ok((blob, _, _)) => break blob,
            Err(Error::BlobAlreadyOpen(..)) => {
                assert!(
                    passes < JOURNAL_RELEASE_PASSES,
                    "single-node tear: blob {name:02x?} of partition {partition} still open after \
                     {passes} executor passes: it has an owner that no abort reached",
                );
                passes += 1;
                reschedule().await;
            }
            Err(error) => {
                panic!("single-node tear: unable to open blob {name:02x?} of {partition}: {error}")
            }
        }
    };
    blob.resize(image.len() as u64)
        .await
        .expect("single-node tear: resize failed");
    if !image.is_empty() {
        blob.write_at(0, image.to_vec(), WriteOptions::default())
            .await
            .expect("single-node tear: write failed");
    }
    blob.sync().await.expect("single-node tear: sync failed");
}

/// Context wrapper that keeps a shadow of each blob it opens while a [`ShadowStorage`] is given,
/// and otherwise forwards every call.
///
/// Every runtime trait is forwarded to the wrapped context. Derived contexts (`child`,
/// `with_attribute`, `shared`, `dedicated`, and the context a spawned task receives) keep the
/// same shadow storage.
#[derive(Clone)]
pub struct TornShadowContext<E> {
    inner: E,
    shadow: Option<ShadowStorage>,
}

impl<E> TornShadowContext<E> {
    /// Wraps `inner`; with `shadow`, its blobs record into it.
    pub const fn new(inner: E, shadow: Option<ShadowStorage>) -> Self {
        Self { inner, shadow }
    }
}

impl<E: Supervisor> Supervisor for TornShadowContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
            shadow: self.shadow.clone(),
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            shadow: self.shadow,
        }
    }
}

impl<E: Clock> Clock for TornShadowContext<E> {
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

impl<E: Metrics> Metrics for TornShadowContext<E> {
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

impl<E: TryRng> TryRng for TornShadowContext<E> {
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

impl<E: TryCryptoRng> TryCryptoRng for TornShadowContext<E> {}

impl<E: Spawner> Spawner for TornShadowContext<E> {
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
        let shadow = self.shadow;
        self.inner.spawn(move |inner| f(Self { inner, shadow }))
    }

    async fn stop(self, value: i32, timeout: Option<Duration>) -> Result<(), Error> {
        self.inner.stop(value, timeout).await
    }

    fn stopped(&self) -> Signal {
        self.inner.stopped()
    }
}

impl<E: Storage> Storage for TornShadowContext<E> {
    type Blob = TornShadowBlob<E::Blob>;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        let (inner, len, version) = self.inner.open_versioned(partition, name, versions).await?;
        let Some(shadow) = &self.shadow else {
            return Ok((
                TornShadowBlob {
                    inner,
                    tracked: None,
                },
                len,
                version,
            ));
        };
        let durable = if len == 0 {
            Vec::new()
        } else {
            inner
                .read_at(0, index(len), ReadOptions::DONT_CACHE)
                .await?
                .coalesce()
                .as_ref()
                .to_vec()
        };
        let key = (partition.to_owned(), name.to_vec());
        let id = shadow.open(key.clone(), version, durable);
        Ok((
            TornShadowBlob {
                inner,
                tracked: Some(Tracked {
                    shadow: shadow.clone(),
                    key,
                    id,
                }),
            },
            len,
            version,
        ))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.inner.remove(partition, name).await?;
        if let Some(shadow) = &self.shadow {
            shadow.remove(partition, name);
        }
        Ok(())
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.inner.scan(partition).await
    }
}

/// The shadow a [`TornShadowBlob`] records into.
struct Tracked {
    shadow: ShadowStorage,
    key: BlobKey,
    id: u64,
}

/// Blob of a [`TornShadowContext`].
///
/// Without a shadow every method forwards at once. With one, a write or resize is recorded once
/// the wrapped blob completes it, and a completed [`Blob::sync`] folds every operation that
/// completed before the sync began into the durable image. [`Blob::start_sync`] runs that sync
/// before it returns its handle, so the fold never depends on the handle being polled. Reads
/// always forward.
pub struct TornShadowBlob<B> {
    inner: B,
    tracked: Option<Tracked>,
}

impl<B: Blob> Blob for TornShadowBlob<B> {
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
        let Some(tracked) = &self.tracked else {
            return self.inner.write_at(offset, bufs, options).await;
        };
        let bufs = bufs.into();
        let mut bytes = Vec::with_capacity(bufs.len());
        bufs.for_each_chunk(|chunk| bytes.extend_from_slice(chunk));
        self.inner.write_at(offset, bufs, options).await?;
        if !bytes.is_empty() {
            let op = if options.contains(WriteOptions::SYNC) {
                PendingOp::SyncedWrite { offset, bytes }
            } else {
                PendingOp::UnsyncedWrite { offset, bytes }
            };
            tracked.shadow.record(&tracked.key, tracked.id, op);
        }
        Ok(())
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        self.inner.resize(len).await?;
        if let Some(tracked) = &self.tracked {
            tracked
                .shadow
                .record(&tracked.key, tracked.id, PendingOp::UnsyncedResize { len });
        }
        Ok(())
    }

    async fn sync(&self) -> Result<(), Error> {
        let Some(tracked) = &self.tracked else {
            return self.inner.sync().await;
        };
        let watermark = tracked.shadow.watermark();
        self.inner.sync().await?;
        tracked.shadow.commit(&tracked.key, tracked.id, watermark);
        Ok(())
    }

    async fn start_sync(&self) -> Handle<()> {
        if self.tracked.is_none() {
            return self.inner.start_sync().await;
        }
        let result = self.sync().await;
        Handle::from_future(async move { result })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yielding_sync::YieldingSyncContext;
    use commonware_runtime::{
        DEFAULT_BLOB_VERSION, Runner as _,
        buffer::paged::{CHECKSUM_SIZE, CacheRef, page_len},
        deterministic::FaultConfig,
    };
    use commonware_storage::journal::segmented::variable::{Config as JournalConfig, Journal};
    use commonware_utils::{FuzzRng, NZU16, NZUsize, TestRng, probability};
    use std::{num::NonZeroU16, panic};

    const PARTITION: &str = "tear";

    /// Every write mode.
    const MODES: [TearWriteMode; 3] = [
        TearWriteMode::Prefix,
        TearWriteMode::Subset,
        TearWriteMode::Garbage,
    ];

    fn plan(torn: bool, mode: TearWriteMode, retention: u8, resize_retention: u8) -> TearPlan {
        TearPlan {
            torn,
            mode,
            retention,
            resize_retention,
            target_unsynced: false,
        }
    }

    fn unsynced(offset: u64, bytes: &[u8]) -> PendingOp {
        PendingOp::UnsyncedWrite {
            offset,
            bytes: bytes.to_vec(),
        }
    }

    fn synced(offset: u64, bytes: &[u8]) -> PendingOp {
        PendingOp::SyncedWrite {
            offset,
            bytes: bytes.to_vec(),
        }
    }

    #[test]
    fn a_clean_plan_drops_unsynced_operations_and_keeps_synced_writes() {
        let pending = [
            unsynced(2, &[0xaa; 4]),
            synced(8, &[0xbb; 2]),
            PendingOp::UnsyncedResize { len: 1 },
            unsynced(12, &[0xcc; 4]),
        ];
        for mode in MODES {
            let image = apply_tear_plan(
                &[1, 2, 3, 4],
                &pending,
                &plan(false, mode, 100, 100),
                &mut TestRng::new(1),
            );
            assert_eq!(image, [1, 2, 3, 4, 0, 0, 0, 0, 0xbb, 0xbb]);
        }
    }

    #[test]
    fn a_prefix_plan_keeps_a_prefix_of_each_unsynced_write() {
        const LEN: usize = 4096;
        // The write starts at the end of the durable image, so the image grows by what it keeps.
        let durable = vec![0x11; 8];
        let pending = [unsynced(8, &[0xaa; LEN])];
        let image = apply_tear_plan(
            &durable,
            &pending,
            &plan(true, TearWriteMode::Prefix, 99, 0),
            &mut TestRng::new(1),
        );
        let kept = image.len() - 8;
        assert!(kept <= LEN);
        assert_eq!(&image[..8], &durable[..], "bytes before the write stay");
        assert!(image[8..].iter().all(|byte| *byte == 0xaa));
        // Durable bytes under the write that the prefix does not reach stay.
        let short = apply_tear_plan(
            &vec![0x11; LEN + 8],
            &pending,
            &plan(true, TearWriteMode::Prefix, 99, 0),
            &mut TestRng::new(1),
        );
        assert_eq!(&short[8..8 + kept], &image[8..]);
        assert!(short[8 + kept..].iter().all(|byte| *byte == 0x11));
    }

    /// A prefix cut is uniform: it does not depend on the retention between 0 and 100, and it
    /// reaches past the middle of a write as often as it stops before it.
    #[test]
    fn a_prefix_cut_is_uniform_over_the_write() {
        const WRITES: usize = 256;
        const LEN: usize = 256;
        let pending: Vec<PendingOp> = (0..WRITES)
            .map(|i| unsynced((i * LEN) as u64, &[0xaa; LEN]))
            .collect();
        let durable = vec![0x11; WRITES * LEN];
        let image = |retention| {
            apply_tear_plan(
                &durable,
                &pending,
                &plan(true, TearWriteMode::Prefix, retention, 0),
                &mut TestRng::new(1),
            )
        };
        let low = image(1);
        assert_eq!(low, image(99), "the retention does not weight a prefix cut");
        let long = low
            .chunks(LEN)
            .filter(|window| {
                let kept = window.iter().take_while(|byte| **byte == 0xaa).count();
                assert!(
                    window[kept..].iter().all(|byte| *byte == 0x11),
                    "a contiguous prefix"
                );
                kept > LEN / 2
            })
            .count();
        // Half of the cuts are expected past the middle; a run of per-byte draws at 1% would
        // almost never reach it (and one at 99% in about 28 of 100 writes).
        assert!(
            long >= WRITES / 4,
            "{long} of {WRITES} cuts past the middle"
        );
    }

    #[test]
    fn a_subset_plan_changes_no_byte_outside_the_write() {
        const LEN: usize = 4096;
        let durable: Vec<u8> = (0..LEN + 64).map(|i| (i % 7) as u8).collect();
        let image = apply_tear_plan(
            &durable,
            &[unsynced(32, &[0xff; LEN])],
            &plan(true, TearWriteMode::Subset, 50, 0),
            &mut TestRng::new(1),
        );
        assert_eq!(image.len(), durable.len());
        assert_eq!(&image[..32], &durable[..32]);
        assert_eq!(&image[32 + LEN..], &durable[32 + LEN..]);
        let window = &image[32..32 + LEN];
        let kept = window.iter().filter(|byte| **byte == 0xff).count();
        assert!(kept > 0 && kept < LEN, "a proper subset ({kept})");
        assert!(
            window
                .iter()
                .zip(&durable[32..32 + LEN])
                .all(|(byte, old)| *byte == 0xff || byte == old),
            "a byte of the write is kept or keeps its durable value"
        );
    }

    #[test]
    fn an_unsynced_write_never_extends_past_its_last_kept_byte() {
        const LEN: usize = 4096;
        let image = apply_tear_plan(
            &[0x11; 4],
            &[unsynced(16, &[0xaa; LEN])],
            &plan(true, TearWriteMode::Subset, 50, 0),
            &mut TestRng::new(1),
        );
        assert_eq!(&image[..4], &[0x11; 4], "the durable bytes stay");
        assert!(
            image[4..16].iter().all(|byte| *byte == 0),
            "the gap before the write is zero"
        );
        assert_eq!(image.last(), Some(&0xaa), "the image ends at a kept byte");
        assert!(image[16..].iter().all(|byte| *byte == 0 || *byte == 0xaa));
        let none = apply_tear_plan(
            &[],
            &[unsynced(4, &[0xaa; 8])],
            &plan(true, TearWriteMode::Prefix, 0, 0),
            &mut TestRng::new(1),
        );
        assert!(none.is_empty(), "nothing kept, nothing extended");
    }

    #[test]
    fn a_whole_plan_keeps_every_unsynced_write_and_resize() {
        let pending = [
            unsynced(2, &[9; 4]),
            PendingOp::UnsyncedResize { len: 3 },
            synced(0, &[5]),
            unsynced(5, &[7; 2]),
        ];
        for mode in MODES {
            let image = apply_tear_plan(
                &[1, 2, 3, 4],
                &pending,
                &plan(true, mode, 100, 100),
                &mut TestRng::new(1),
            );
            assert_eq!(image, [5, 2, 9, 0, 0, 7, 7]);
        }
    }

    #[test]
    fn a_resize_survives_or_drops_with_its_retention() {
        let pending = [PendingOp::UnsyncedResize { len: 2 }];
        let keep = plan(true, TearWriteMode::Prefix, 0, 100);
        let drop = plan(true, TearWriteMode::Prefix, 0, 0);
        let durable = [1, 2, 3, 4];
        assert_eq!(
            apply_tear_plan(&durable, &pending, &keep, &mut TestRng::new(1)),
            [1, 2]
        );
        assert_eq!(
            apply_tear_plan(&durable, &pending, &drop, &mut TestRng::new(1)),
            durable
        );
    }

    #[test]
    fn a_sync_folds_only_operations_that_completed_before_it_began() {
        let shadow = ShadowStorage::default();
        let key = (PARTITION.to_owned(), b"blob".to_vec());
        let id = shadow.open(key.clone(), DEFAULT_BLOB_VERSION, vec![1, 2]);
        shadow.record(&key, id, unsynced(2, &[3]));
        let watermark = shadow.watermark();
        shadow.record(&key, id, unsynced(3, &[4]));
        shadow.commit(&key, id, watermark);
        let state = shadow.state.lock();
        let blob = &state.blobs[&key];
        assert_eq!(blob.durable, [1, 2, 3]);
        assert_eq!(blob.pending.len(), 1, "the later write stays unsynced");
        assert_eq!(blob.pending[0].1, unsynced(3, &[4]));
    }

    #[test]
    fn a_synced_write_retires_the_unsynced_writes_it_covers() {
        let shadow = ShadowStorage::default();
        let key = (PARTITION.to_owned(), b"blob".to_vec());
        let id = shadow.open(key.clone(), DEFAULT_BLOB_VERSION, vec![1, 2]);
        shadow.record(&key, id, unsynced(2, &[3, 3]));
        shadow.record(&key, id, synced(2, &[4, 4]));
        assert!(!shadow.has_unsynced(PARTITION), "the twin is retired");
        {
            let state = shadow.state.lock();
            let blob = &state.blobs[&key];
            assert_eq!(blob.durable, [1, 2, 4, 4], "a leading synced write folds");
            assert!(blob.pending.is_empty());
        }

        // A write the synced one covers only in part stays, and keeps the synced write behind it.
        shadow.record(&key, id, unsynced(3, &[5, 5]));
        shadow.record(&key, id, synced(2, &[6, 6]));
        assert!(shadow.has_unsynced(PARTITION));
        let state = shadow.state.lock();
        let blob = &state.blobs[&key];
        assert_eq!(blob.durable, [1, 2, 4, 4]);
        let pending: Vec<_> = blob.pending.iter().map(|(_, op)| op.clone()).collect();
        assert_eq!(pending, [unsynced(3, &[5, 5]), synced(2, &[6, 6])]);
    }

    #[test]
    fn a_planted_forgetful_shadow_counts_no_write_as_synced() {
        let shadow = ShadowStorage::default();
        shadow.forget_syncs();
        let key = (PARTITION.to_owned(), b"blob".to_vec());
        let id = shadow.open(key.clone(), DEFAULT_BLOB_VERSION, Vec::new());
        shadow.record(&key, id, synced(0, &[1]));
        let watermark = shadow.watermark();
        shadow.commit(&key, id, watermark);
        assert!(shadow.has_unsynced(PARTITION));
        shadow.reset();
        let id = shadow.open(key.clone(), DEFAULT_BLOB_VERSION, Vec::new());
        shadow.record(&key, id, synced(0, &[1]));
        assert!(!shadow.has_unsynced(PARTITION), "a reset clears the plant");
    }

    #[test]
    fn plans_draw_every_value_of_every_dimension() {
        let mut rng = FuzzRng::new(vec![7; 32]);
        let plans: Vec<TearPlan> = (0..256).map(|_| TearPlan::draw(&mut rng)).collect();
        assert!(plans.iter().any(|plan| plan.torn) && plans.iter().any(|plan| !plan.torn));
        let whole =
            |plan: &TearPlan| plan.torn && plan.retention == 100 && plan.resize_retention == 100;
        assert!(plans.iter().any(whole), "a whole plan");
        assert!(
            plans
                .iter()
                .any(|plan| plan.torn && !whole(plan) && plan.retention < 100),
            "a torn plan"
        );
        assert!(
            plans
                .iter()
                .filter(|plan| !plan.torn)
                .all(|plan| plan.retention == 0 && plan.resize_retention == 0),
            "a clean plan keeps nothing"
        );
        for mode in MODES {
            assert!(plans.iter().any(|plan| plan.mode == mode), "{mode:?}");
        }
        assert!(plans.iter().any(|plan| plan.target_unsynced));
        assert!(plans.iter().any(|plan| !plan.target_unsynced));
        assert!(
            plans
                .iter()
                .all(|plan| plan.retention <= 100 && plan.resize_retention <= 100)
        );
    }

    #[test]
    fn a_removal_forgets_the_shadow_and_a_stale_handle_records_nothing() {
        deterministic::Runner::default().start(|context| async move {
            let shadow = ShadowStorage::default();
            let storage = TornShadowContext::new(context.child("storage"), Some(shadow.clone()));
            let (blob, _) = storage.open(PARTITION, b"a").await.unwrap();
            blob.write_at(0, vec![1; 4], WriteOptions::default())
                .await
                .unwrap();
            assert!(shadow.has_unsynced(PARTITION));
            storage.remove(PARTITION, Some(b"a")).await.unwrap();
            assert!(!shadow.has_unsynced(PARTITION));
            blob.write_at(4, vec![2; 4], WriteOptions::default())
                .await
                .unwrap();
            assert!(
                !shadow.has_unsynced(PARTITION),
                "a removed blob's handle records nothing"
            );

            let (renewed, _) = storage.open(PARTITION, b"a").await.unwrap();
            blob.write_at(8, vec![3; 4], WriteOptions::default())
                .await
                .unwrap();
            assert!(
                !shadow.has_unsynced(PARTITION),
                "the old handle does not record into the new open"
            );
            renewed
                .write_at(0, vec![4; 4], WriteOptions::default())
                .await
                .unwrap();
            assert!(shadow.has_unsynced(PARTITION));
            drop((blob, renewed));
            storage.remove(PARTITION, None).await.unwrap();
            assert!(shadow.state.lock().blobs.is_empty());
        });
    }

    #[test]
    fn an_open_takes_what_the_blob_holds_as_its_durable_image() {
        for (flush, kept) in [(probability!(0.0), false), (probability!(1.0), true)] {
            deterministic::Runner::default().start(|context| async move {
                context
                    .storage()
                    .set_config(FaultConfig::default().reopen_flush(flush));
                let shadow = ShadowStorage::default();
                let storage =
                    TornShadowContext::new(context.child("storage"), Some(shadow.clone()));
                let (blob, _) = storage.open(PARTITION, b"a").await.unwrap();
                blob.write_at(0, vec![1; 4], WriteOptions::default())
                    .await
                    .unwrap();
                blob.sync().await.unwrap();
                blob.write_at(4, vec![2; 4], WriteOptions::default())
                    .await
                    .unwrap();
                drop(blob);
                let (_blob, len) = storage.open(PARTITION, b"a").await.unwrap();
                let expected: Vec<u8> = if kept {
                    [[1; 4], [2; 4]].concat()
                } else {
                    vec![1; 4]
                };
                assert_eq!(len, expected.len() as u64);
                let state = shadow.state.lock();
                let blob = &state.blobs[&(PARTITION.to_owned(), b"a".to_vec())];
                assert_eq!(blob.durable, expected);
                assert!(blob.pending.is_empty());
            });
        }
    }

    /// Reads the content of blob `name` through a fresh open on the raw context.
    async fn content(context: &deterministic::Context, name: &[u8]) -> Vec<u8> {
        let (blob, len) = context.open(PARTITION, name).await.unwrap();
        if len == 0 {
            return Vec::new();
        }
        let read = blob
            .read_at(0, len as usize, ReadOptions::default())
            .await
            .unwrap();
        read.coalesce().as_ref().to_vec()
    }

    /// A node writes a synced prefix and an unsynced tail through the suspended-sync stack, from
    /// a task its owner spawned, and is aborted while its sync of the tail waits. The tear then
    /// leaves exactly the plan's image on the blob, whether a reopen would have kept or
    /// discarded the tail, and with the holder task not yet dropped when it starts.
    #[test]
    fn a_tear_rewrites_the_exact_crash_image() {
        // Far more turns than the owner needs to be aborted once the holder signals.
        const TURNS: u32 = 4096;
        const SYNCED: usize = 64;
        const TAIL: usize = 2048;
        const SEED: [u8; 8] = [3; 8];
        let plans = [
            plan(false, TearWriteMode::Subset, 100, 100),
            plan(true, TearWriteMode::Prefix, 100, 100),
            plan(true, TearWriteMode::Prefix, 98, 100),
            plan(true, TearWriteMode::Subset, 50, 100),
            plan(true, TearWriteMode::Garbage, 0, 100),
        ];
        for flush in [probability!(0.0), probability!(1.0)] {
            for plan in plans {
                deterministic::Runner::default().start(|context| async move {
                    context
                        .storage()
                        .set_config(FaultConfig::default().reopen_flush(flush));
                    let shadow = ShadowStorage::default();
                    let (waiting, mut waiting_rx) = futures::channel::mpsc::unbounded();
                    let owner = context.child("owner").spawn({
                        let shadow = shadow.clone();
                        move |owner| async move {
                            let _holder = owner.child("holder").spawn(move |holder| async move {
                                let storage = YieldingSyncContext::new(
                                    TornShadowContext::new(holder, Some(shadow)),
                                    TURNS,
                                );
                                let (blob, _) = storage.open(PARTITION, b"blob").await.unwrap();
                                blob.write_at(0, vec![0xaa; SYNCED], WriteOptions::SYNC)
                                    .await
                                    .unwrap();
                                blob.sync().await.unwrap();
                                blob.write_at(
                                    SYNCED as u64,
                                    vec![0xbb; TAIL],
                                    WriteOptions::default(),
                                )
                                .await
                                .unwrap();
                                waiting.unbounded_send(()).unwrap();
                                blob.sync().await.unwrap();
                                futures::future::pending::<()>().await;
                            });
                            futures::future::pending::<()>().await;
                        }
                    });
                    futures::StreamExt::next(&mut waiting_rx).await.unwrap();
                    owner.abort();
                    assert!(owner.await.is_err());

                    let before = counters();
                    let reached = reach::count(reach::labels::fault::TORN_GARBAGE);
                    let outcome = tear_partition(
                        &context,
                        PARTITION,
                        &shadow,
                        &plan,
                        &mut FuzzRng::new(SEED.to_vec()),
                    )
                    .await;
                    let expected = apply_tear_plan(
                        &[0xaa; SYNCED],
                        &[unsynced(SYNCED as u64, &[0xbb; TAIL])],
                        &plan,
                        &mut FuzzRng::new(SEED.to_vec()),
                    );
                    let image = content(&context, b"blob").await;
                    assert_eq!(image, expected, "{plan:?}");

                    let clean = vec![0xaa; SYNCED];
                    let whole = [vec![0xaa; SYNCED], vec![0xbb; TAIL]].concat();
                    let lost = usize::from(image != whole);
                    let partial = usize::from(image != whole && image != clean);
                    // At retention 0 every byte of the tail lies past the synced prefix and is
                    // replaced by a random one.
                    let garbage = usize::from(plan.mode == TearWriteMode::Garbage);
                    assert_eq!(
                        outcome,
                        TearOutcome {
                            blobs: 1,
                            lost,
                            partial,
                            garbage,
                            ops: 1
                        },
                        "{plan:?}"
                    );
                    assert_eq!(
                        counters(),
                        Counters {
                            tears: before.tears + 1,
                            lost: before.lost + lost as u64,
                            partial: before.partial + partial as u64,
                            garbage: before.garbage + garbage as u64,
                        }
                    );
                    assert_eq!(
                        reach::count(reach::labels::fault::TORN_GARBAGE),
                        reached + garbage as u64,
                        "{plan:?}"
                    );
                    assert!(
                        shadow.state.lock().blobs.is_empty(),
                        "the tear forgets the partition's shadows"
                    );
                });
            }
        }
    }

    /// A synced write through the suspended-sync wrapper reaches the shadow unsynced, waits, and
    /// reaches it again synced: once it returns, nothing of it is at risk.
    #[test]
    fn a_suspended_synced_write_leaves_nothing_unsynced_once_it_returns() {
        deterministic::Runner::default().start(|context| async move {
            let shadow = ShadowStorage::default();
            let storage = YieldingSyncContext::new(
                TornShadowContext::new(context.child("storage"), Some(shadow.clone())),
                8,
            );
            let (blob, _) = storage.open(PARTITION, b"a").await.unwrap();
            blob.write_at(0, vec![1; 64], WriteOptions::SYNC)
                .await
                .unwrap();
            assert!(!shadow.has_unsynced(PARTITION));
            blob.write_at(64, vec![2; 64], WriteOptions::default())
                .await
                .unwrap();
            assert!(shadow.has_unsynced(PARTITION));
        });
    }

    /// The wait ends once an unsynced operation is recorded, and at [`UNSYNCED_WAIT`] when none
    /// comes.
    #[test]
    fn the_wait_ends_at_unsynced_work_or_at_its_bound() {
        const DELAY: Duration = Duration::from_millis(10);
        deterministic::Runner::default().start(|context| async move {
            let shadow = ShadowStorage::default();
            let start = context.current();
            wait_for_unsynced(&context, &shadow, PARTITION).await;
            assert!(context.current().duration_since(start).unwrap() >= UNSYNCED_WAIT);

            let writer = context.child("writer").spawn({
                let shadow = shadow.clone();
                move |writer| async move {
                    let storage = TornShadowContext::new(writer.child("storage"), Some(shadow));
                    let (blob, _) = storage.open(PARTITION, b"a").await.unwrap();
                    blob.write_at(0, vec![1; 4], WriteOptions::SYNC)
                        .await
                        .unwrap();
                    writer.sleep(DELAY).await;
                    blob.write_at(4, vec![2; 4], WriteOptions::default())
                        .await
                        .unwrap();
                    blob
                }
            });
            let start = context.current();
            wait_for_unsynced(&context, &shadow, PARTITION).await;
            let waited = context.current().duration_since(start).unwrap();
            assert!(shadow.has_unsynced(PARTITION));
            assert!(waited >= DELAY && waited < UNSYNCED_WAIT, "{waited:?}");
            drop(writer.await.unwrap());
        });
    }

    /// A started sync with a shadow folds what completed before it, before its handle resolves.
    #[test]
    fn an_armed_start_sync_folds_before_it_returns() {
        deterministic::Runner::default().start(|context| async move {
            let shadow = ShadowStorage::default();
            let storage = TornShadowContext::new(context.child("storage"), Some(shadow.clone()));
            let (blob, _) = storage.open(PARTITION, b"a").await.unwrap();
            blob.write_at(0, vec![1; 4], WriteOptions::default())
                .await
                .unwrap();
            blob.resize(2).await.unwrap();
            let handle = blob.start_sync().await;
            assert!(!shadow.has_unsynced(PARTITION));
            handle.await.unwrap();
            let state = shadow.state.lock();
            assert_eq!(
                state.blobs[&(PARTITION.to_owned(), b"a".to_vec())].durable,
                [1, 1]
            );
        });
    }

    /// A blob whose unsynced write a raw reopen made durable is rewritten from its stale shadow
    /// by a later tear, back to the image before that write; once its partition is forgotten,
    /// the tear leaves it alone.
    #[test]
    fn a_forgotten_partition_keeps_a_tear_from_restoring_a_stale_image() {
        deterministic::Runner::default().start(|context| async move {
            for forget in [false, true] {
                let shadow = ShadowStorage::default();
                let storage =
                    TornShadowContext::new(context.child("storage"), Some(shadow.clone()));
                let name: &[u8] = if forget { b"b" } else { b"a" };
                let (blob, _) = storage.open(PARTITION, name).await.unwrap();
                blob.write_at(0, vec![1; 4], WriteOptions::SYNC)
                    .await
                    .unwrap();
                blob.write_at(0, vec![2; 4], WriteOptions::default())
                    .await
                    .unwrap();
                drop(blob);
                // The restart's raw open keeps the unsynced write.
                let (raw, _) = context.open(PARTITION, name).await.unwrap();
                raw.write_at(0, vec![2; 4], WriteOptions::SYNC)
                    .await
                    .unwrap();
                drop(raw);
                if forget {
                    shadow.forget(PARTITION);
                }
                let outcome = tear_partition(
                    &context,
                    PARTITION,
                    &shadow,
                    &plan(false, TearWriteMode::Prefix, 0, 0),
                    &mut TestRng::new(1),
                )
                .await;
                let expected = if forget { [2; 4] } else { [1; 4] };
                assert_eq!(content(&context, name).await, expected, "forget={forget}");
                assert_eq!(outcome == TearOutcome::default(), forget, "forget={forget}");
            }
        });
    }

    #[test]
    fn a_tear_skips_partitions_without_unsynced_operations() {
        deterministic::Runner::default().start(|context| async move {
            let shadow = ShadowStorage::default();
            let storage = TornShadowContext::new(context.child("storage"), Some(shadow.clone()));
            let (blob, _) = storage.open(PARTITION, b"a").await.unwrap();
            blob.write_at(0, vec![1; 4], WriteOptions::SYNC)
                .await
                .unwrap();
            let (other, _) = storage.open("other", b"b").await.unwrap();
            other
                .write_at(0, vec![2; 4], WriteOptions::default())
                .await
                .unwrap();
            drop((blob, other));
            let before = counters();
            let outcome = tear_partition(
                &context,
                PARTITION,
                &shadow,
                &plan(false, TearWriteMode::Prefix, 0, 0),
                &mut TestRng::new(1),
            )
            .await;
            assert_eq!(outcome, TearOutcome::default());
            assert_eq!(counters(), before);
            assert!(shadow.has_unsynced("other"), "another partition stays");
        });
    }

    #[test]
    fn the_crash_classes_have_their_documented_odds() {
        let classes: Vec<CrashClass> = (0..CrashClass::DRAWS).map(CrashClass::of).collect();
        let count = |class| classes.iter().filter(|drawn| **drawn == class).count() as u16;
        assert_eq!(
            count(CrashClass::Clean),
            CrashClass::DRAWS / u16::from(CLEAN_CRASH_ODDS)
        );
        assert_eq!(
            count(CrashClass::Whole),
            CrashClass::DRAWS / u16::from(WHOLE_CRASH_ODDS)
        );
        assert_eq!(
            count(CrashClass::Torn),
            CrashClass::DRAWS - count(CrashClass::Clean) - count(CrashClass::Whole)
        );
    }

    /// A tear rewrites every blob of the partition with an unsynced operation, in key order on
    /// one stream, and skips a blob whose shadow outlived it, so it never creates a blob. The
    /// skipped blob sorts first and takes no draw from the stream.
    #[test]
    fn a_tear_rewrites_several_blobs_in_order_and_never_creates_one() {
        const SEED: [u8; 8] = [5; 8];
        deterministic::Runner::default().start(|context| async move {
            let shadow = ShadowStorage::default();
            let storage = TornShadowContext::new(context.child("storage"), Some(shadow.clone()));
            for (name, byte) in [(b"c", 0xcc), (b"a", 0xaa), (b"b", 0xbb)] {
                let (blob, _) = storage.open(PARTITION, name).await.unwrap();
                blob.write_at(0, vec![byte; 512], WriteOptions::default())
                    .await
                    .unwrap();
            }
            // Removed on the raw context, so its shadow stays.
            context.remove(PARTITION, Some(b"a")).await.unwrap();
            let plan = plan(true, TearWriteMode::Subset, 50, 0);
            let outcome = tear_partition(
                &context,
                PARTITION,
                &shadow,
                &plan,
                &mut FuzzRng::new(SEED.to_vec()),
            )
            .await;
            assert_eq!(outcome.blobs, 2);
            let mut rng = FuzzRng::new(SEED.to_vec());
            for (name, byte) in [(b"b", 0xbb), (b"c", 0xcc)] {
                let expected = apply_tear_plan(&[], &[unsynced(0, &[byte; 512])], &plan, &mut rng);
                assert_eq!(content(&context, name).await, expected);
            }
            assert_eq!(
                context.scan(PARTITION).await.unwrap(),
                vec![b"b".to_vec(), b"c".to_vec()]
            );

            // A partition removed whole on the raw context stays missing.
            let (blob, _) = storage.open("gone", b"x").await.unwrap();
            blob.write_at(0, vec![1; 4], WriteOptions::default())
                .await
                .unwrap();
            drop(blob);
            context.remove("gone", None).await.unwrap();
            let outcome = tear_partition(
                &context,
                "gone",
                &shadow,
                &plan,
                &mut FuzzRng::new(SEED.to_vec()),
            )
            .await;
            assert_eq!(outcome, TearOutcome::default());
            assert!(matches!(
                context.scan("gone").await,
                Err(Error::PartitionMissing(_))
            ));
        });
    }

    /// A blob that a task no abort reached still holds is a harness error.
    #[test]
    #[should_panic(expected = "still open after")]
    fn a_tear_of_a_blob_still_held_panics() {
        deterministic::Runner::default().start(|context| async move {
            let shadow = ShadowStorage::default();
            let storage = TornShadowContext::new(context.child("storage"), Some(shadow.clone()));
            let (blob, _) = storage.open(PARTITION, b"a").await.unwrap();
            blob.write_at(0, vec![1; 4], WriteOptions::default())
                .await
                .unwrap();
            tear_partition(
                &context,
                PARTITION,
                &shadow,
                &plan(false, TearWriteMode::Prefix, 0, 0),
                &mut TestRng::new(1),
            )
            .await;
            drop(blob);
        });
    }

    /// The same storage program through a wrapper without a shadow and on the bare context
    /// leaves the same runtime state.
    #[test]
    fn a_wrapper_without_a_shadow_changes_nothing() {
        async fn program<S: Storage>(storage: &S) -> Vec<u8> {
            let (blob, _) = storage.open(PARTITION, b"a").await.unwrap();
            blob.write_at(0, vec![1; 64], WriteOptions::default())
                .await
                .unwrap();
            blob.write_at(32, vec![2; 64], WriteOptions::SYNC)
                .await
                .unwrap();
            blob.resize(80).await.unwrap();
            blob.sync().await.unwrap();
            blob.write_at(80, vec![3; 16], WriteOptions::default())
                .await
                .unwrap();
            blob.start_sync().await.await.unwrap();
            let read = blob
                .read_at(0, 96, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            drop(blob);
            storage.open(PARTITION, b"b").await.unwrap();
            storage.remove(PARTITION, Some(b"b")).await.unwrap();
            assert_eq!(storage.scan(PARTITION).await.unwrap(), vec![b"a".to_vec()]);
            read.as_ref().to_vec()
        }
        let run = |wrapped: bool| {
            deterministic::Runner::new(deterministic::Config::new().with_seed(5)).start(
                |context| async move {
                    let read = {
                        let storage = context.child("storage");
                        if wrapped {
                            let shadowed = TornShadowContext::new(storage, None);
                            program(&shadowed).await
                        } else {
                            program(&storage).await
                        }
                    };
                    (read, context.auditor().state(), context.storage_audit())
                },
            )
        };
        assert_eq!(run(true), run(false));
    }

    #[test]
    fn scope_installs_and_restores_the_shadow() {
        assert!(current().is_none());
        {
            let _outer = scope();
            let outer = current().expect("a scope installs a shadow");
            {
                let _inner = scope();
                assert!(!Arc::ptr_eq(&current().unwrap().state, &outer.state));
            }
            assert!(Arc::ptr_eq(&current().unwrap().state, &outer.state));
        }
        assert!(current().is_none());
        let unwound = panic::catch_unwind(|| {
            let _guard = scope();
            panic!("unwind");
        });
        assert!(unwound.is_err());
        assert!(current().is_none());
    }

    /// A `Garbage` tear draws its cut as a `Prefix` tear does, so with one unsynced write it keeps
    /// the bytes a `Prefix` tear keeps on the same stream, and it replaces every other byte the
    /// write changes with one unlike both the earlier and the submitted byte, a zero past the end
    /// included. A byte the write resubmits unchanged, a byte outside the write and a synced write
    /// stay, and a later synced write lands on top.
    #[test]
    fn a_garbage_plan_replaces_only_the_bytes_a_write_changes() {
        // The write resubmits its durable byte at 8..16, changes it at 16..32 and runs past the
        // end of the blob at 32..40, with zeros at 36..40.
        let durable = vec![1u8; 32];
        let submitted: Vec<u8> = [&[1u8; 8][..], &[2; 8], &[3; 12], &[0; 4]].concat();
        let pending = [
            synced(0, &[5; 4]),
            unsynced(8, &submitted),
            synced(36, &[6; 2]),
        ];
        let mut images = BTreeMap::new();
        for retention in [0, 50, 99] {
            let tear = |mode| {
                apply_tear_plan(
                    &durable,
                    &pending,
                    &plan(true, mode, retention, 0),
                    &mut TestRng::new(1),
                )
            };
            let image = tear(TearWriteMode::Garbage);
            assert_eq!(image, tear(TearWriteMode::Garbage), "a seeded tear replays");
            let prefix = tear(TearWriteMode::Prefix);
            assert_eq!(image.len(), 40, "{retention}");
            assert_eq!(&image[..4], &[5; 4], "a synced write stays");
            assert_eq!(
                &image[4..16],
                &[1; 12],
                "bytes outside and resubmitted bytes stay"
            );
            assert_eq!(&image[36..38], &[6; 2], "a later synced write lands on top");
            for at in (16..36).chain(38..40) {
                let byte = submitted[at - 8];
                let kept = prefix.get(at) == Some(&byte);
                assert_eq!(
                    image[at] == byte,
                    kept,
                    "the prefix cut ({retention}, {at})"
                );
                if !kept {
                    let earlier = durable.get(at).copied().unwrap_or(0);
                    assert_ne!(image[at], earlier, "a random byte ({retention}, {at})");
                }
                if retention == 0 {
                    assert!(!kept, "retention 0 keeps nothing ({at})");
                }
            }
            images.insert(retention, image);
        }
        assert_eq!(
            images[&50], images[&99],
            "the cut does not depend on the retention"
        );
    }

    /// `garble` writes the bytes `kept` marks, puts a random byte at every other position the
    /// write changes, a zero past the end included, keeps a byte the write resubmits, and marks
    /// exactly the positions that hold a random byte.
    #[test]
    fn garble_keeps_the_marked_bytes_and_replaces_every_other_changed_one() {
        let mut image = vec![1u8; 4];
        // Random bytes of an earlier write at 1 and 3; the write covers 3 and not 1.
        let mut random = vec![false, true, false, true];
        // At 2 the write resubmits the earlier byte, at 3 it changes it, and 4..7 are past the end.
        let bytes = [1, 5, 5, 0, 0];
        let kept = [false, true, false, true, false];
        garble(
            &mut image,
            &mut random,
            2,
            &bytes,
            &kept,
            &mut TestRng::new(1),
        );
        assert_eq!(image.len(), 7);
        assert_eq!(&image[..4], &[1, 1, 1, 5], "outside, resubmitted, kept");
        assert!(![0, 5].contains(&image[4]), "a random byte past the end");
        assert_eq!(image[5], 0, "a kept zero past the end");
        assert_ne!(image[6], 0, "an omitted zero past the end is random");
        assert_eq!(random, [false, true, false, false, true, false, true]);
    }

    /// A blob counts as garbage only while its image holds a random byte: a later synced write
    /// that covers it or a later resize that cuts it off removes it from the count.
    #[test]
    fn a_garbage_count_skips_random_bytes_a_later_operation_removes() {
        let resize = |len| PendingOp::UnsyncedResize { len };
        let cases = [
            (vec![1, 2], vec![unsynced(0, &[9, 9]), resize(0)], false),
            (vec![1, 2], vec![unsynced(0, &[9, 9]), resize(1)], true),
            (
                Vec::new(),
                vec![
                    unsynced(0, &[1, 2, 3, 4]),
                    synced(0, &[5, 6]),
                    synced(2, &[7, 8]),
                ],
                false,
            ),
            (
                Vec::new(),
                vec![
                    unsynced(0, &[1, 2, 3, 4]),
                    synced(0, &[5, 6]),
                    synced(2, &[7]),
                ],
                true,
            ),
        ];
        let plan = plan(true, TearWriteMode::Garbage, 0, 100);
        for (durable, pending, holds) in cases {
            let (image, garbled) = crash_image(&durable, &pending, &plan, &mut TestRng::new(1));
            assert_eq!(garbled, holds, "{pending:?}");
            assert_eq!(
                image,
                apply_tear_plan(&durable, &pending, &plan, &mut TestRng::new(1))
            );
            assert_eq!(
                image == settle(&durable, &pending, true),
                !holds,
                "{pending:?}"
            );
        }
    }

    /// A random byte never repeats either byte it excludes, and takes every other value.
    #[test]
    fn a_random_byte_differs_from_both_bytes_it_excludes() {
        let mut rng = TestRng::new(1);
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                let byte = random_byte(a, b, &mut rng);
                assert!(byte != a && byte != b, "{a} {b} {byte}");
            }
        }
        for (a, b) in [(0, 0), (0, u8::MAX), (7, 200), (u8::MAX, u8::MAX)] {
            let drawn: BTreeSet<u8> = (0..8192).map(|_| random_byte(a, b, &mut rng)).collect();
            let others: BTreeSet<u8> = (0..=u8::MAX)
                .filter(|byte| *byte != a && *byte != b)
                .collect();
            assert_eq!(drawn, others, "{a} {b}");
        }
    }

    /// Payload bytes of one record of the test-only sector format of [`sector`].
    const RECORD_PAYLOAD: usize = 8;
    /// Bytes of one sector of that format.
    const SECTOR: usize = 4 + RECORD_PAYLOAD + 4;

    fn sector_checksum(body: &[u8]) -> [u8; 4] {
        commonware_cryptography_crc::checksum(body).to_le_bytes()
    }

    /// A sector holding `payload`: a little-endian `u32` length, the payload padded with zeros to
    /// [`RECORD_PAYLOAD`] bytes, and a little-endian CRC32 of both.
    fn sector(payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).expect("a short payload");
        let mut sector = len.to_le_bytes().to_vec();
        sector.extend_from_slice(payload);
        sector.resize(SECTOR - 4, 0);
        let checksum = sector_checksum(&sector);
        sector.extend_from_slice(&checksum);
        sector
    }

    /// The payload of the sector at the start of `bytes`, read checksum first.
    fn read_checked(bytes: &[u8]) -> Option<Vec<u8>> {
        let (body, checksum) = bytes.get(..SECTOR)?.split_at(SECTOR - 4);
        if sector_checksum(body) != checksum {
            return None;
        }
        let len = u32::from_le_bytes(body[..4].try_into().expect("four bytes")) as usize;
        (len <= RECORD_PAYLOAD).then(|| body[4..4 + len].to_vec())
    }

    /// The planted reader: it reads as many payload bytes as the length says before it checks the
    /// checksum. A length past [`RECORD_PAYLOAD`] makes that read run past the record and fails it;
    /// a record cut short reads as none.
    fn read_length_first(bytes: &[u8]) -> Option<Vec<u8>> {
        let len = u32::from_le_bytes(bytes.get(..4)?.try_into().expect("four bytes")) as usize;
        let payload = bytes.get(4..4 + len);
        assert!(
            len <= RECORD_PAYLOAD,
            "UNCHECKED-LENGTH violated: a read of {len} bytes before its checksum"
        );
        let payload = payload?.to_vec();
        let (body, checksum) = bytes.get(..SECTOR)?.split_at(SECTOR - 4);
        (sector_checksum(body) == checksum).then_some(payload)
    }

    /// A reader that trusts a length before its checksum fails only on a `Garbage` tear. A record
    /// written past the end of a blob keeps each byte of its length as written or zero under a
    /// `Prefix` or `Subset` tear, so the length never exceeds the one written; a `Garbage` tear
    /// writes the record to its end at every retention and at retention 0 makes every byte of the
    /// length nonzero. A reader that checks the checksum first reads the synced record in every
    /// mode and the torn one only when it is whole.
    #[test]
    fn a_garbage_tear_fails_a_reader_that_trusts_a_length_before_its_checksum() {
        let durable = sector(b"synced");
        let pending = [unsynced(SECTOR as u64, &sector(b"torn"))];
        let tear = |mode, retention| {
            let mut image = apply_tear_plan(
                &durable,
                &pending,
                &plan(true, mode, retention, 0),
                &mut TestRng::new(1),
            );
            let torn = image.split_off(SECTOR);
            (image, torn)
        };
        for mode in MODES {
            for retention in [0, 50, 99, 100] {
                let (synced, torn) = tear(mode, retention);
                assert_eq!(read_checked(&synced), Some(b"synced".to_vec()));
                if mode == TearWriteMode::Garbage {
                    assert_eq!(torn.len(), SECTOR, "{retention}: the write reaches its end");
                }
                let read = read_checked(&torn);
                if retention == 100 {
                    assert_eq!(
                        read,
                        Some(b"torn".to_vec()),
                        "{mode:?}: a whole write reads back"
                    );
                } else if mode != TearWriteMode::Garbage {
                    assert_eq!(read_length_first(&torn), read, "{mode:?} {retention}");
                }
            }
        }
        let (_, torn) = tear(TearWriteMode::Garbage, 0);
        assert!(torn[..4].iter().all(|byte| *byte != 0), "{torn:?}");
        assert_eq!(read_checked(&torn), None);
        let failure = panic::catch_unwind(|| read_length_first(&torn))
            .expect_err("the planted reader fails on a garbage tear");
        let message = failure
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.starts_with("UNCHECKED-LENGTH violated:"),
            "{message}"
        );
    }

    /// A journal record that a node synced survives a `Garbage` tear of the record it appended
    /// next, and recovery rejects the torn record by its page checksum. The journal's paged writer
    /// rewrites the partial page and resubmits the synced record and the checksum slot that covers
    /// it unchanged, so the tear writes random bytes only into the appended record and the other
    /// slot: the page's checksum-validated length ends at the synced record, and the reopened
    /// journal replays that record alone, finishes, and ends the section there. On the same crash
    /// a `Prefix` tear that keeps nothing also loses the record, and a whole plan keeps it.
    #[test]
    fn a_garbage_tear_of_a_journal_append_keeps_the_synced_record() {
        // Far more turns than the crash needs to land in the wait of the second sync.
        const TURNS: u32 = 4096;
        const SYNCED: u64 = 0x5151_5151;
        const TORN: u64 = 0x7272_7272;
        const PAGE: NonZeroU16 = NZU16!(64);
        const PHYSICAL_PAGE: u64 = PAGE.get() as u64 + CHECKSUM_SIZE;
        fn config() -> JournalConfig<()> {
            JournalConfig {
                partition: PARTITION.into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE, NZUsize!(4)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            }
        }
        // Each plan, whether it keeps the appended record, and its garbage count.
        let cases = [
            (plan(true, TearWriteMode::Garbage, 0, 0), false, 1),
            (plan(true, TearWriteMode::Prefix, 0, 0), false, 0),
            (plan(true, TearWriteMode::Garbage, 100, 100), true, 0),
        ];
        for (plan, keeps_torn, garbage) in cases {
            let before = counters();
            let reached = reach::count(reach::labels::fault::TORN_GARBAGE);
            let run = deterministic::Runner::default().start(|context| async move {
                let shadow = ShadowStorage::default();
                let (appended, mut appended_rx) = futures::channel::mpsc::unbounded();
                let writer = context.child("writer").spawn({
                    let shadow = shadow.clone();
                    move |writer| async move {
                        let storage = YieldingSyncContext::new(
                            TornShadowContext::new(writer, Some(shadow)),
                            TURNS,
                        );
                        let mut recovery =
                            Journal::<_, u64>::init(storage, config(), ReadOptions::default())
                                .await
                                .unwrap();
                        assert!(recovery.next().await.is_none());
                        let journal = recovery.finish().unwrap();
                        let (journal, _, _) = journal.append(0, &SYNCED).await.unwrap();
                        let journal = journal.sync(0).await.unwrap();
                        let synced_end = journal.size(0).unwrap();
                        let (journal, _, _) = journal.append(0, &TORN).await.unwrap();
                        let torn_end = journal.size(0).unwrap();
                        appended.unbounded_send((synced_end, torn_end)).unwrap();
                        let _journal = journal.sync(0).await.unwrap();
                        futures::future::pending::<()>().await;
                    }
                });
                let ends = futures::StreamExt::next(&mut appended_rx).await.unwrap();
                wait_for_unsynced(&context, &shadow, PARTITION).await;
                assert!(shadow.has_unsynced(PARTITION), "the append is unsynced");
                writer.abort();
                assert!(writer.await.is_err());
                let outcome =
                    tear_partition(&context, PARTITION, &shadow, &plan, &mut TestRng::new(1)).await;
                let names = context.scan(PARTITION).await.unwrap();
                assert_eq!(names.len(), 1, "one section");
                let (blob, len) = context.open(PARTITION, &names[0]).await.unwrap();
                assert_eq!(len, PHYSICAL_PAGE, "both records sit in one page");
                let page = blob
                    .read_at(0, PHYSICAL_PAGE as usize, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce();
                drop(blob);
                let covered = page_len(page.as_ref(), PAGE.get().into());
                let reopen = context.child("reopen");
                let mut recovery =
                    Journal::<_, u64>::init(reopen, config(), ReadOptions::default())
                        .await
                        .unwrap();
                let mut items = Vec::new();
                while let Some(item) = recovery.next().await {
                    items.push(item.unwrap().3);
                }
                let size = recovery.finish().unwrap().size(0).unwrap();
                (ends, covered, items, size, outcome)
            });
            let ((synced_end, torn_end), covered, items, size, outcome) = run;
            assert!(synced_end < torn_end && torn_end <= u64::from(PAGE.get()));
            let (kept, expected) = if keeps_torn {
                (torn_end, vec![SYNCED, TORN])
            } else {
                (synced_end, vec![SYNCED])
            };
            assert_eq!(covered, Some(kept as usize), "{plan:?}: the valid checksum");
            assert_eq!(items, expected, "{plan:?}");
            assert_eq!(size, kept, "{plan:?}: the recovered section");
            assert_eq!(outcome.blobs, 1, "{plan:?}");
            assert_eq!(outcome.garbage, garbage, "{plan:?}");
            assert_eq!(counters().garbage, before.garbage + garbage as u64);
            assert_eq!(
                reach::count(reach::labels::fault::TORN_GARBAGE),
                reached + garbage as u64
            );
        }
    }
}
