#![cfg_attr(not(test), no_main)]

//! Contiguous journal crash recovery across repeated crash/recover cycles.
//!
//! A journal is an append-only log of items. Appends are buffered. `sync` and `commit` establish
//! durability, while the configured crash policy may retain unsynchronized storage mutations. On
//! the next `init()` the journal must rebuild a consistent state from whatever survived. This
//! target tests recovering after storage faults.
//!
//! # Cycles
//!
//! One fuzz input drives a single journal through a series of *cycles*, each one crash-and-recover
//! round:
//!   1. `init()` recovers the journal left by the previous cycle's crash.
//!   2. Check it against the `Expected` carried from that crash.
//!   3. Append and query under fault injection (the cycle's `ops`).
//!   4. Drop the journal without a clean shutdown: the crash. Unsynchronized bytes survive
//!      according to the configured write-retention policy.
//!
//! Between cycles, a chain of recovery attempts runs under storage faults, each crashing into
//! the next. The next clean `init()` verifies that checkpoint before operations continue.
//!
//! `Crash` markers split the op list into one `ops` list per cycle. Driving recovery repeatedly on
//! the same journal is the point: watermark, pruning-metadata, and section-layout bugs often need a
//! recover-then-mutate-then-recover sequence to appear, not just a single crash.
//!
//! `Reset` markers also end a cycle, but route the next recovery through `init_at_size`: the
//! between-cycle faulted attempt runs the reset itself so its staged clear can crash anywhere,
//! and the cycle's clean recovery then checks the staged-clear contract (see [Recovery]).
//!
//! `CrashAtMost` markers end a cycle like `Crash`, but route the next recovery through
//! `init_at_most` on the crashed image: the between-cycle faulted attempt runs the bounded
//! initialization so its truncation can crash anywhere, and the cycle's clean recovery reruns
//! it and checks the capped contract (see [Recovery::AtMost]).
//!
//! # Expected
//!
//! A crash can land anywhere in a range, so `Expected` tracks conservative bounds (a
//! guaranteed-durable prefix plus size/pruning ceilings), not an exact state. Retained positions
//! above the durable prefix are still content-checked: every readable frame is CRC-gated and
//! composed of old or new bytes only, so a recovered item must be one of the values recorded at
//! that position (see `candidates`). `assert_matches_expected` checks recovery falls within
//! them. `to_expected` then snapshots it as the next cycle's start.
//!
//! # Faults
//!
//! The operation phase runs under write/sync/resize fault injection. `write_config` controls write
//! failures and whether retained bytes form a prefix or arbitrary subset, while
//! `partial_resize_rate` can stop a failed truncation at an intermediate length. Each release of
//! parked deletions additionally arms input-driven remove failures, sampled per blob removal, so a
//! deletion can fail after removing only some of its blobs and strand a partially pruned image for
//! recovery.
//!
//! # Deferred deletion
//!
//! A prune's deletion parks until a `ReleaseRemovals` op runs every parked deletion oldest first,
//! so syncs, commits, prunes and the crash can all happen while a deletion is pending. The crash
//! drops the deletions still parked, so recovery can find every blob they released. A bounded
//! reopen first runs them, as an open waits for earlier deletions in its partition.
//!
//! # Started syncs
//!
//! `StartSync` begins a durable sync and either drops the handle or holds it. A failed call ends
//! the cycle like any other mutation error. A dropped handle leaves the recorded durable bounds
//! unchanged while the journal stays in use. A held handle is observed before the next durability
//! operation. Completion raises the guaranteed durable length to the size at the call, and failure
//! requires the next `sync` to fail, since the journal must retain a failure its caller may never
//! have observed.
//!
//! # Positions
//!
//! Position arguments (`Read`, `ReopenAtMost`, `Replay`) come straight from the fuzzer, so a random
//! `u64` is almost always out of range. `Read` and `Replay` run twice (`Read` skips the clamped
//! pass on an empty journal): once with the value clamped into the live range, which must take the
//! success path, and once with the raw value, which exercises the validation path (`ItemPruned`
//! below the start, `ItemOutOfRange` past the end). `ReopenAtMost` runs once, usually clamped into
//! the retained range, which starts below the live range after a prune inside a section, and
//! occasionally raw.

use arbitrary::{Arbitrary, Unstructured};
use commonware_runtime::{
    Handle, ReadOptions, Runner, Supervisor as _, deterministic, mocks::DeferredRemoveContext,
};
use commonware_storage::journal::{
    Error,
    contiguous::{
        Contiguous,
        fixed::{Config as FixedConfig, Journal as FixedJournal},
        variable::{Config as VariableConfig, Journal as VariableJournal},
    },
};
use commonware_storage_fuzz::{
    bounded_buffer, bounded_items, bounded_page_cache_size, bounded_page_size, faulted_recovery,
};
use commonware_utils::{Entropy, NZU64, NZUsize, Probability, probability, sequence::FixedBytes};
use futures::StreamExt;
#[cfg(not(test))]
use libfuzzer_sys::fuzz_target;
use std::{
    collections::HashMap,
    future::Future,
    num::{NonZeroU16, NonZeroUsize},
    ops::Range,
};

/// Item size for journal entries (32 bytes like a hash digest).
const ITEM_SIZE: usize = 32;

/// The journals' storage. Every prune deletion parks until [JournalOperation::ReleaseRemovals]
/// runs it, and a crash drops the deletions still parked.
type Context = DeferredRemoveContext<deterministic::Context>;

/// The journal item type.
type Item = FixedBytes<ITEM_SIZE>;

/// Buffer size used for internal verification replays.
const VERIFY_REPLAY_BUF: usize = 1024;

/// Maximum number of operations per fuzz input.
const MAX_OPERATIONS: usize = 128;

/// Reset targets are taken modulo this bound, keeping `Expected::values` and per-recovery scans
/// small while still spanning multiple sections at every `items_per_section`.
const MAX_RESET_SIZE: u64 = 256;

/// A fault rate in [0.0, 1.0]. Allows 0 so the fuzzer can disable individual fault types.
fn bounded_rate(u: &mut Unstructured<'_>) -> arbitrary::Result<Probability> {
    let percent: u8 = u.int_in_range(0..=100)?;
    Ok(probability!(u64::from(percent), 100))
}

/// Op sequence capped at `MAX_OPERATIONS`. A derived `Vec` would instead grow with input length.
fn bounded_operations(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<JournalOperation>> {
    let num_ops = u.int_in_range(0..=MAX_OPERATIONS)?;
    (0..num_ops)
        .map(|_| JournalOperation::arbitrary(u))
        .collect()
}

/// Journal type selector.
#[derive(Arbitrary, Debug, Clone, Copy)]
enum JournalType {
    Fixed,
    Variable,
}

/// Operations that can be performed on the journal.
#[derive(Arbitrary, Debug, Clone)]
enum JournalOperation {
    /// Append a single item to the journal.
    Append { value: [u8; ITEM_SIZE] },
    /// Read an item at a specific position.
    Read { pos: u64 },
    /// Sync the journal to storage.
    Sync,
    /// Begin a durable sync. Drop the handle unobserved, or hold it until the next durability
    /// operation observes it.
    StartSync { hold: bool },
    /// Capture and drop a snapshot reader, writing buffered full pages without a durability
    /// barrier.
    Snapshot,
    /// Commit the journal.
    Commit,
    /// Reopen the journal with an initialization bound.
    ReopenAtMost { size: u64 },
    /// Prune items before a position.
    Prune { min_pos: u64 },
    /// Run every parked deletion.
    ReleaseRemovals,
    /// Replay items from the journal.
    Replay {
        #[arbitrary(with = bounded_buffer)]
        buffer: usize,
        start_pos: u64,
    },
    /// End the current cycle: drop the journal without a clean sync and recover in the next cycle.
    Crash,
    /// End the current cycle and recover through an `init_at_size` reset (see [Recovery::Reset]).
    Reset { size: u64, complete: bool },
    /// End the current cycle by crashing and recover through `init_at_most` (see
    /// [Recovery::AtMost]).
    CrashAtMost { size: u64 },
}

/// Fuzz input containing fault injection parameters and operations.
#[derive(Arbitrary, Debug)]
struct FuzzInput {
    /// Which journal type to test.
    journal_type: JournalType,
    /// Page size for the page cache.
    #[arbitrary(with = bounded_page_size)]
    page_size: u16,
    /// Number of pages in the page cache.
    #[arbitrary(with = bounded_page_cache_size)]
    page_cache_size: usize,
    /// Items per section/blob.
    #[arbitrary(with = bounded_items)]
    items_per_section: u64,
    /// Write buffer size.
    #[arbitrary(with = bounded_buffer)]
    write_buffer: usize,
    /// Replay buffer size.
    #[arbitrary(with = bounded_buffer)]
    replay_buffer: usize,
    /// Failure and byte-retention configuration for write operations.
    write_config: deterministic::WriteConfig,
    /// Failure rate for sync operations.
    #[arbitrary(with = bounded_rate)]
    sync_failure_rate: Probability,
    /// Failure rate for resize operations (truncation during initialization/prune).
    #[arbitrary(with = bounded_rate)]
    resize_failure_rate: Probability,
    /// Probability that a resize failure is partial.
    #[arbitrary(with = bounded_rate)]
    partial_resize_rate: Probability,
    /// Remove failure rate armed only while parked deletions run, sampled per blob removal so a
    /// deletion can fail after removing only some of its blobs (removals run oldest-first).
    #[arbitrary(with = bounded_rate)]
    remove_failure_rate: Probability,
    /// Operations to execute, split into one `ops` list per cycle at each `Crash` or
    /// `Reset` marker.
    #[arbitrary(with = bounded_operations)]
    operations: Vec<JournalOperation>,
    /// Byte stream driving the runtime rng: all in-run randomness, fault sampling, and the
    /// faulted recovery chain's depth and shapes.
    entropy: Entropy,
}

/// Journal config plus fault-injection rates, shared by every cycle.
#[derive(Clone, Copy)]
struct Params {
    page_size: NonZeroU16,
    page_cache_size: NonZeroUsize,
    items_per_section: u64,
    write_buffer: NonZeroUsize,
    replay_buffer: NonZeroUsize,
    write_config: deterministic::WriteConfig,
    sync_rate: Probability,
    resize_rate: Probability,
    partial_resize_rate: Probability,
    remove_rate: Probability,
}

impl Params {
    /// The fault config applied during the operation phase of each cycle.
    fn fault_config(&self) -> deterministic::FaultConfig {
        deterministic::FaultConfig {
            write_rate: Some(self.write_config),
            sync_rate: Some(self.sync_rate),
            resize_rate: Some(deterministic::ResizeConfig {
                failure_rate: self.resize_rate,
                partial_rate: self.partial_resize_rate,
            }),
            ..Default::default()
        }
    }

    /// The fault config armed while parked deletions run: the op-phase faults plus remove
    /// failures, so a deletion can fail after removing only some of its blobs.
    fn prune_fault_config(&self) -> deterministic::FaultConfig {
        deterministic::FaultConfig {
            remove_rate: Some(self.remove_rate),
            ..self.fault_config()
        }
    }
}

/// Conservative bounds on what a recovery may produce after an unclean shutdown:
/// - positions `[0, durable_prune)` are pruned (reads return `ItemPruned`),
/// - positions `[max_prune, durable_len)` hold the exact content `values[pos]`,
/// - positions `[durable_len, max_size)` are absent or hold a value recorded at that position,
///   either the latest append `values[pos]` or an alternate in `candidates[pos]`,
/// - the recovered size is in `[durable_len, max_size]`,
/// - the recovered pruning boundary is in `[durable_prune, max_prune]`.
///
/// A prune raises the live boundary that `bounds()` reports to the requested position, capped at
/// the size, even when it removes no section. Only section removals persist, so recovery
/// restarts at the first retained section, or at an `init_at_size` origin the checkpoint records
/// inside it. The model pins its pruning bounds to that durable floor. In-cycle reads check
/// against the live bounds.
#[derive(Clone, Default)]
struct Expected {
    /// Guaranteed-durable prefix length. It is also the minimum recovered size.
    durable_len: u64,
    /// Upper bound on the recovered size.
    max_size: u64,
    /// Guaranteed pruning floor. Positions below are guaranteed pruned.
    durable_prune: u64,
    /// Upper bound on the recovered pruning boundary.
    max_prune: u64,
    /// Latest value appended at each position (index == position).
    values: Vec<Item>,
    /// Values whose append failed after possibly persisting. Cleared by every barrier that
    /// pins content exactly.
    candidates: HashMap<u64, Vec<Item>>,
}

impl Expected {
    /// State after a completed `init_at_size(target)`: fully pruned at `target` with no items.
    /// `values` can stay empty because content is only checked on `[boundary, size)`,
    /// an empty range here.
    fn reset(target: u64) -> Self {
        Self {
            durable_len: target,
            max_size: target,
            durable_prune: target,
            max_prune: target,
            values: Vec::new(),
            candidates: HashMap::new(),
        }
    }

    /// Successful append: not durable until the next sync/commit, so only raise the ceiling.
    fn appended(&mut self, item: Item) {
        self.values.push(item);
        self.max_size = self.max_size.max(self.values.len() as u64);
    }

    /// Failed append: the item may have partially persisted, so raise the ceiling and keep the
    /// item admissible at the position it targeted.
    fn append_failed(&mut self, size_before: u64, item: Item) {
        self.max_size = self.max_size.max(size_before + 1);
        self.candidates.entry(size_before).or_default().push(item);
    }

    /// A completed data barrier pins size and content. The pruning bounds move only through
    /// [Self::pruned] and [Self::may_prune].
    fn committed(&mut self, size: u64) {
        self.durable_len = size;
        self.max_size = size;

        // The barrier makes prior truncations durable and every recorded value exact, so no
        // alternate values remain admissible.
        self.candidates.clear();
    }

    /// A held `start_sync` handle completed: everything appended before the call is durable and
    /// exact. Later appends stay non-durable, so the size ceiling is untouched.
    fn started_sync_completed(&mut self, size: u64) {
        self.durable_len = self.durable_len.max(size);
        self.candidates.retain(|&pos, _| pos >= size);
    }

    /// A successful bounded initializer durably fixes the complete retained prefix.
    fn reopened(&mut self, end: u64) {
        self.values.truncate(end as usize);
        self.candidates.clear();
        self.durable_len = end;
        self.max_size = end;
    }

    /// Failed initialization may have truncated, but no value was recorded afterward (the cycle
    /// ends), so surviving positions keep their exact content.
    fn initialization_failed(&mut self, target: u64, prev_size: u64) {
        self.durable_len = self.durable_len.min(target);
        self.max_size = self.max_size.max(prev_size);
    }

    /// A successful prune that removed sections durably deletes every section below `floor`, the
    /// start of the section holding the new boundary, so recovery reopens exactly there. The floor
    /// only moves forward.
    fn pruned(&mut self, floor: u64) {
        self.durable_prune = floor;
        self.max_prune = floor;
    }

    /// A prune that failed, or whose deletion has not completed, may have deleted sections
    /// (oldest-first) up to `ceiling`, but not certain.
    fn may_prune(&mut self, ceiling: u64) {
        self.max_prune = self.max_prune.max(ceiling);
    }

    /// The cap a `CrashAtMost` marker with raw `size` selects: at least the pruning ceiling, so
    /// a clean bounded recovery is never asked for a pruned position, and at most one past the
    /// size ceiling, so the cap sometimes exceeds everything the crash could have left.
    fn bounded_target(&self, size: u64) -> u64 {
        self.max_prune + size % (self.max_size.saturating_sub(self.max_prune) + 2)
    }

    /// Bounds after `init_at_most(target)` recovers the crashed image, whether or not a faulted
    /// attempt at the same cap truncated first: the cap bounds the recovered size, and every
    /// position the crash made durable survives up to the cap.
    fn capped(&self, target: u64) -> Self {
        let mut capped = self.clone();
        capped.durable_len = self.durable_len.min(target);
        capped.max_size = self.max_size.min(target);
        capped
    }
}

/// Trait abstracting over fixed and variable journals for the fuzz test.
trait FuzzJournal: Sized {
    type Config: Clone;

    fn config(partition: &str, params: &Params) -> Self::Config;

    fn init(ctx: Context, cfg: Self::Config) -> impl Future<Output = Result<Self, Error>> + Send;

    fn init_at_size(
        ctx: Context,
        cfg: Self::Config,
        size: u64,
    ) -> impl Future<Output = Result<Self, Error>> + Send;

    fn size(&self) -> impl Future<Output = u64> + Send;
    fn bounds(&self) -> Range<u64>;

    fn append(self, item: Item) -> impl Future<Output = Result<(Self, u64), Error>> + Send;
    fn read(&self, pos: u64) -> impl Future<Output = Result<Item, Error>> + Send;
    fn sync(self) -> impl Future<Output = Result<Self, Error>> + Send;
    fn start_sync(self) -> impl Future<Output = Result<(Self, Handle<()>), Error>> + Send;
    fn snapshot(self) -> impl Future<Output = Result<Self, Error>> + Send;
    fn commit(self) -> impl Future<Output = Result<Self, Error>> + Send;
    fn init_at_most(
        ctx: Context,
        cfg: Self::Config,
        size: u64,
    ) -> impl Future<Output = Result<Self, Error>> + Send;

    /// Prune, leaving the deletion of the released blobs to [Self::wait_for_removals].
    fn prune(self, min_pos: u64) -> impl Future<Output = Result<(Self, bool), Error>> + Send;

    /// Wait for the deletion of every blob an earlier prune released. A deletion failure is fatal
    /// to the journal and leaves the same image as a prune interrupted during its oldest-first
    /// removals.
    fn wait_for_removals(&self) -> impl Future<Output = Result<(), Error>> + Send;

    fn replay(
        &self,
        start_pos: u64,
        buffer: NonZeroUsize,
    ) -> impl Future<Output = Result<Vec<(u64, Item)>, Error>> + Send;

    fn destroy(self) -> impl Future<Output = Result<(), Error>> + Send;
}

/// Drain a reader's replay stream into a `(position, item)` vector.
async fn collect_replay<C: Contiguous<Item = Item>>(
    reader: &C,
    start_pos: u64,
    buffer: NonZeroUsize,
) -> Result<Vec<(u64, Item)>, Error> {
    let stream = reader
        .replay(
            start_pos..reader.bounds().end,
            buffer,
            ReadOptions::default(),
        )
        .await?;
    futures::pin_mut!(stream);
    let mut out = Vec::new();
    while let Some(batch) = stream.next().await {
        out.extend(batch?);
    }
    Ok(out)
}

impl FuzzJournal for FixedJournal<Context, Item> {
    type Config = FixedConfig;

    fn config(partition: &str, params: &Params) -> Self::Config {
        FixedConfig {
            partition: partition.into(),
            items_per_blob: NZU64!(params.items_per_section),
            page_cache: commonware_runtime::buffer::paged::CacheRef::new(
                params.page_size,
                params.page_cache_size,
            ),
            write_buffer: params.write_buffer,
            replay_buffer: params.replay_buffer,
        }
    }

    async fn init(ctx: Context, cfg: Self::Config) -> Result<Self, Error> {
        FixedJournal::init(ctx, cfg).await
    }

    async fn init_at_size(ctx: Context, cfg: Self::Config, size: u64) -> Result<Self, Error> {
        FixedJournal::init_at_size(ctx, cfg, size).await
    }

    async fn size(&self) -> u64 {
        FixedJournal::size(self)
    }

    fn bounds(&self) -> Range<u64> {
        Contiguous::bounds(self)
    }

    async fn append(self, item: Item) -> Result<(Self, u64), Error> {
        FixedJournal::append(self, &item).await
    }

    async fn read(&self, pos: u64) -> Result<Item, Error> {
        Contiguous::read(self, pos).await
    }

    async fn sync(self) -> Result<Self, Error> {
        FixedJournal::sync(self).await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Error> {
        FixedJournal::start_sync(self).await
    }

    async fn snapshot(self) -> Result<Self, Error> {
        let (journal, reader) = FixedJournal::snapshot(self).await?;
        drop(reader);
        Ok(journal)
    }

    async fn commit(self) -> Result<Self, Error> {
        FixedJournal::commit(self).await
    }

    async fn init_at_most(ctx: Context, cfg: Self::Config, size: u64) -> Result<Self, Error> {
        FixedJournal::init_at_most(ctx, cfg, size).await
    }

    async fn prune(self, min_pos: u64) -> Result<(Self, bool), Error> {
        FixedJournal::prune(self, min_pos).await
    }

    async fn wait_for_removals(&self) -> Result<(), Error> {
        FixedJournal::wait_for_removals(self).await
    }

    async fn replay(
        &self,
        start_pos: u64,
        buffer: NonZeroUsize,
    ) -> Result<Vec<(u64, Item)>, Error> {
        collect_replay(self, start_pos, buffer).await
    }

    async fn destroy(self) -> Result<(), Error> {
        FixedJournal::destroy(self).await
    }
}

impl FuzzJournal for VariableJournal<Context, Item> {
    type Config = VariableConfig<()>;

    fn config(partition: &str, params: &Params) -> Self::Config {
        VariableConfig {
            partition: partition.into(),
            items_per_section: NZU64!(params.items_per_section),
            compression: None,
            codec_config: (),
            page_cache: commonware_runtime::buffer::paged::CacheRef::new(
                params.page_size,
                params.page_cache_size,
            ),
            write_buffer: params.write_buffer,
            replay_buffer: params.replay_buffer,
        }
    }

    async fn init(ctx: Context, cfg: Self::Config) -> Result<Self, Error> {
        VariableJournal::init(ctx, cfg).await
    }

    async fn init_at_size(ctx: Context, cfg: Self::Config, size: u64) -> Result<Self, Error> {
        VariableJournal::init_at_size(ctx, cfg, size).await
    }

    async fn size(&self) -> u64 {
        VariableJournal::size(self)
    }

    fn bounds(&self) -> Range<u64> {
        Contiguous::bounds(self)
    }

    async fn append(self, item: Item) -> Result<(Self, u64), Error> {
        VariableJournal::append(self, &item).await
    }

    async fn read(&self, pos: u64) -> Result<Item, Error> {
        Contiguous::read(self, pos).await
    }

    async fn sync(self) -> Result<Self, Error> {
        VariableJournal::sync(self).await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Error> {
        VariableJournal::start_sync(self).await
    }

    async fn snapshot(self) -> Result<Self, Error> {
        let (journal, reader) = VariableJournal::snapshot(self).await?;
        drop(reader);
        Ok(journal)
    }

    async fn init_at_most(ctx: Context, cfg: Self::Config, size: u64) -> Result<Self, Error> {
        VariableJournal::init_at_most(ctx, cfg, size).await
    }

    async fn prune(self, min_pos: u64) -> Result<(Self, bool), Error> {
        VariableJournal::prune(self, min_pos).await
    }

    async fn wait_for_removals(&self) -> Result<(), Error> {
        VariableJournal::wait_for_removals(self).await
    }

    async fn replay(
        &self,
        start_pos: u64,
        buffer: NonZeroUsize,
    ) -> Result<Vec<(u64, Item)>, Error> {
        collect_replay(self, start_pos, buffer).await
    }

    async fn commit(self) -> Result<Self, Error> {
        VariableJournal::commit(self).await
    }

    async fn destroy(self) -> Result<(), Error> {
        VariableJournal::destroy(self).await
    }
}

/// Verify the recovered journal matches the `Expected` carried from the previous (crashed) cycle.
async fn assert_matches_expected<J: FuzzJournal>(journal: &J, expected: &Expected) {
    let Range {
        start: boundary,
        end: size,
    } = journal.bounds();
    assert!(size >= boundary, "size {size} < boundary {boundary}");

    // Size and boundary fall within the expected bounds.
    assert!(
        size >= expected.durable_len,
        "recovered size {size} < durable_len {}",
        expected.durable_len
    );
    assert!(
        size <= expected.max_size,
        "recovered size {size} > max_size {}",
        expected.max_size
    );
    assert!(
        boundary >= expected.durable_prune,
        "recovered boundary {boundary} < durable_prune {}",
        expected.durable_prune
    );
    assert!(
        boundary <= expected.max_prune,
        "recovered boundary {boundary} > max_prune {}",
        expected.max_prune
    );

    // Below the boundary every position is pruned.
    for pos in 0..boundary {
        match journal.read(pos).await {
            Err(Error::ItemPruned(_)) => {}
            other => panic!("expected ItemPruned below boundary at {pos}, got {other:?}"),
        }
    }

    // Within [boundary, size) every position is readable. The durable prefix must hold exactly the
    // recorded content. Every retained position above it must hold a value the run actually wrote
    // there: the latest recorded append, or a failed append that persisted. Items are saved for the
    // replay cross-check below.
    let mut read_items = Vec::with_capacity((size - boundary) as usize);
    for pos in boundary..size {
        let item = journal
            .read(pos)
            .await
            .unwrap_or_else(|e| panic!("in-bounds pos {pos} unreadable: {e:?}"));
        if pos < expected.durable_len {
            assert_eq!(
                item, expected.values[pos as usize],
                "content mismatch at durable pos {pos}"
            );
        } else {
            let admissible = expected.values.get(pos as usize) == Some(&item)
                || expected
                    .candidates
                    .get(&pos)
                    .is_some_and(|alternates| alternates.contains(&item));
            assert!(
                admissible,
                "content at retained pos {pos} was never written there: {item:?}"
            );
        }
        read_items.push(item);
    }

    // Replay must yield exactly [boundary, size) contiguously and agree with `read()` everywhere.
    let items = journal
        .replay(boundary, NZUsize!(VERIFY_REPLAY_BUF))
        .await
        .expect("replay during recovery verification");
    assert_eq!(
        items.len() as u64,
        size - boundary,
        "replay returned {} items but bounds are [{boundary}, {size})",
        items.len()
    );
    for (i, (pos, item)) in items.iter().enumerate() {
        let expected_pos = boundary + i as u64;
        assert_eq!(
            *pos, expected_pos,
            "replay non-contiguous: got {pos}, expected {expected_pos}"
        );
        assert_eq!(*item, read_items[i], "replay/read divergence at {pos}");
    }
}

/// The first position of the section holding `pos`.
const fn section_floor(pos: u64, items_per_section: u64) -> u64 {
    pos / items_per_section * items_per_section
}

/// Read the recovered journal back into an `Expected` pinned to exactly that state.
async fn to_expected<J: FuzzJournal>(journal: &J) -> Expected {
    let bounds = journal.bounds();
    let items = journal
        .replay(bounds.start, NZUsize!(VERIFY_REPLAY_BUF))
        .await
        .expect("to_expected replay");
    let mut values = vec![Item::from([0u8; ITEM_SIZE]); bounds.end as usize];
    for (pos, item) in items {
        values[pos as usize] = item;
    }
    Expected {
        durable_len: bounds.end,
        max_size: bounds.end,
        durable_prune: bounds.start,
        max_prune: bounds.start,
        values,
        candidates: HashMap::new(),
    }
}

/// Check `read(pos)` against `bounds`. No read faults are injected and `read` is a pure lookup, so
/// anything but `Ok` in range / `ItemPruned` below / `ItemOutOfRange` past the end is a real bug.
fn assert_read(result: Result<Item, Error>, pos: u64, bounds: &Range<u64>) {
    let ok = match &result {
        Ok(_) => bounds.contains(&pos),
        Err(Error::ItemPruned(_)) => pos < bounds.start,
        Err(Error::ItemOutOfRange(_)) => pos >= bounds.end,
        Err(_) => false,
    };
    assert!(
        ok,
        "read at {pos} (bounds [{}, {})) returned {result:?}",
        bounds.start, bounds.end
    );
}

/// Check a raw-position replay. Validation precedes any I/O, so an out-of-range start is
/// deterministic: `< start` -> `ItemPruned`, `> end` -> `ItemOutOfRange` (`== end` is in
/// range). Replay is a pure read and read faults are never injected, so an in-range start
/// must succeed and any other result is a real bug.
fn assert_raw_replay(result: Result<Vec<(u64, Item)>, Error>, start_pos: u64, bounds: &Range<u64>) {
    let ok = match &result {
        Ok(_) => start_pos >= bounds.start && start_pos <= bounds.end,
        Err(Error::ItemPruned(_)) => start_pos < bounds.start,
        Err(Error::ItemOutOfRange(_)) => start_pos > bounds.end,
        Err(_) => false,
    };
    assert!(
        ok,
        "raw replay at {start_pos} (bounds [{}, {})) returned {result:?}",
        bounds.start, bounds.end
    );
}

/// Assert the items from replaying an in-bounds `start` are exactly positions `[start, bounds.end)`,
/// contiguous and in order.
fn assert_replay_suffix(items: &[(u64, Item)], start: u64, bounds: &Range<u64>) {
    assert_eq!(
        items.len() as u64,
        bounds.end - start,
        "replay from {start} returned {} items, expected suffix [{start}, {})",
        items.len(),
        bounds.end
    );
    for (i, (pos, _)) in items.iter().enumerate() {
        let want = start + i as u64;
        assert_eq!(
            *pos, want,
            "replay from {start} non-contiguous: got {pos}, expected {want}"
        );
    }
}

/// Observe every held `start_sync` handle before a durability operation. A completed handle raises
/// the durable lower bound to the size at its call. A failed one must have been retained by the
/// journal, so the next sync fails and the cycle ends.
async fn settle_held<J: FuzzJournal>(
    journal: J,
    held: &mut Vec<(u64, Handle<()>)>,
    expected: &mut Expected,
) -> Option<J> {
    let mut failed = false;
    for (size, handle) in held.drain(..) {
        match handle.await {
            Ok(()) => expected.started_sync_completed(size),
            Err(_) => failed = true,
        }
    }
    if failed {
        assert!(
            journal.sync().await.is_err(),
            "sync succeeded after a start_sync handle reported failure"
        );
        return None;
    }
    Some(journal)
}

/// Run every parked deletion and wait for the journal's. Success moves the durable floor to
/// `parked`, the floor of the latest prune whose deletion was parked. Returns `None` when a
/// deletion failed, which is fatal to the journal.
async fn release_removals<J: FuzzJournal>(
    ctx: &Context,
    journal: J,
    expected: &mut Expected,
    parked: &mut Option<u64>,
) -> Option<J> {
    ctx.removes.release(&ctx.inner).await;
    journal.wait_for_removals().await.ok()?;
    if let Some(floor) = parked.take() {
        expected.pruned(floor);
    }
    Some(journal)
}

/// Run a cycle's ops under faults, updating `expected`. Stops early on a mutable-method error,
/// which may have left the journal inconsistent. The journal is then dropped to crash. Reads and
/// replays never fault, so a bad one panics instead of ending the cycle.
async fn run_ops<J: FuzzJournal>(
    ctx: &Context,
    mut journal: J,
    expected: &mut Expected,
    ops: &[JournalOperation],
    params: Params,
    cfg: J::Config,
) {
    let faults = ctx.inner.storage_fault_config();
    let mut held: Vec<(u64, Handle<()>)> = Vec::new();
    let mut parked = None;
    for op in ops {
        // Every durability operation first observes the held start_sync handles, so a completed
        // handle never raises the durable floor across a bounded reopen and a retained failure
        // surfaces where the contract says it must.
        if matches!(
            op,
            JournalOperation::Sync
                | JournalOperation::Commit
                | JournalOperation::ReopenAtMost { .. }
                | JournalOperation::Prune { .. }
        ) {
            journal = match settle_held(journal, &mut held, expected).await {
                Some(journal) => journal,
                None => return,
            };
        }

        // A mutation error ends the cycle.
        journal = match op {
            JournalOperation::Append { value } => {
                let item = Item::from(*value);
                let size_before = journal.size().await;
                match journal.append(item.clone()).await {
                    Ok((journal, pos)) => {
                        assert_eq!(pos, size_before, "append returned non-contiguous position");
                        expected.appended(item);
                        journal
                    }
                    Err(err) => {
                        assert!(
                            !matches!(err, Error::Corruption(_)),
                            "append reported corruption mid-cycle: {err:?}"
                        );
                        expected.append_failed(size_before, item);
                        return;
                    }
                }
            }

            JournalOperation::Read { pos } => {
                // A clamped retained position must read successfully before testing raw bounds.
                let bounds = journal.bounds();
                if !bounds.is_empty() {
                    let target = bounds.start + (*pos % (bounds.end - bounds.start));
                    assert_read(journal.read(target).await, target, &bounds);
                }

                // The raw position independently exercises out-of-range validation.
                assert_read(journal.read(*pos).await, *pos, &bounds);
                journal
            }

            JournalOperation::Sync => match journal.sync().await {
                Ok(journal) => {
                    expected.committed(journal.bounds().end);
                    journal
                }
                Err(err) => {
                    assert!(
                        !matches!(err, Error::Corruption(_)),
                        "sync reported corruption mid-cycle: {err:?}"
                    );
                    return;
                }
            },

            // A failed call ends the cycle. The handle carries the sync outcome: dropping it
            // leaves the durable bounds unchanged while the journal stays in use. Held handles
            // are observed before the next durability operation.
            JournalOperation::StartSync { hold } => {
                let size = journal.size().await;
                match journal.start_sync().await {
                    Ok((journal, handle)) => {
                        if *hold {
                            held.push((size, handle));
                        } else {
                            drop(handle);
                        }
                        journal
                    }
                    Err(err) => {
                        assert!(
                            !matches!(err, Error::Corruption(_)),
                            "start_sync reported corruption mid-cycle: {err:?}"
                        );
                        return;
                    }
                }
            }

            // A snapshot writes buffered full pages without a durability barrier and keeps the
            // partial tail in memory. A full-page write may extend a previously partial page.
            // No durability expectation changes.
            JournalOperation::Snapshot => match journal.snapshot().await {
                Ok(journal) => journal,
                Err(err) => {
                    assert!(
                        !matches!(err, Error::Corruption(_)),
                        "snapshot reported corruption mid-cycle: {err:?}"
                    );
                    return;
                }
            },

            JournalOperation::Commit => match journal.commit().await {
                Ok(journal) => {
                    expected.committed(journal.size().await);
                    journal
                }
                Err(err) => {
                    assert!(
                        !matches!(err, Error::Corruption(_)),
                        "commit reported corruption mid-cycle: {err:?}"
                    );
                    return;
                }
            },

            JournalOperation::ReopenAtMost { size } => {
                // The reopen's open waits for the parked deletions, which run without remove
                // faults.
                let Some(journal) = release_removals(ctx, journal, expected, &mut parked).await
                else {
                    return;
                };
                let bounds = journal.bounds();

                // A reopen starts at the oldest retained position, which a prune inside a section
                // leaves below the live boundary. Within a cycle the model's pruning floor is
                // exactly that position.
                let retained_start = expected.durable_prune;

                // Usually clamp to a valid retained target, which may sit below the live
                // boundary. Occasionally pass the raw value to exercise the validation paths.
                let use_raw_target = *size % 8 == 0;
                let target = if use_raw_target {
                    *size
                } else {
                    retained_start + (*size % (bounds.end - retained_start + 1))
                };

                // Establish the pre-cap durable image and release its owner before recovery.
                let synced = match journal.sync().await {
                    Ok(journal) => journal,
                    Err(_) => return,
                };
                expected.committed(bounds.end);
                drop(synced);
                match J::init_at_most(ctx.child("capped"), cfg.clone(), target).await {
                    Ok(journal) => {
                        assert_eq!(
                            journal.bounds(),
                            retained_start..target.min(bounds.end),
                            "bounded initialization landed off its retained start or cap"
                        );
                        expected.reopened(journal.bounds().end);
                        journal
                    }
                    // Any error ends the cycle. Validation errors reject before mutating, and
                    // only a target below the retained start is invalid, so seeing one for any
                    // other target is a bug. Any other error may have interrupted the truncation
                    // and lost data above `target`, so lower durable_len conservatively.
                    Err(e @ Error::ItemPruned(_)) => {
                        assert!(
                            target < retained_start,
                            "initialize at retained target {target} (retained [{retained_start}, \
                             {})) returned {e:?}",
                            bounds.end
                        );
                        return;
                    }
                    Err(err) => {
                        assert!(
                            !matches!(err, Error::Corruption(_)),
                            "initialization reported corruption mid-cycle: {err:?}"
                        );
                        expected.initialization_failed(target.min(bounds.end), bounds.end);
                        return;
                    }
                }
            }

            JournalOperation::Prune { min_pos } => {
                // Raw position: `prune` caps it to size internally, covering prune-past-size.
                let Range {
                    start: boundary,
                    end: size,
                } = journal.bounds();

                let outcome = match journal.prune(*min_pos).await {
                    Ok((journal, pruned)) => {
                        // The live boundary moves to the requested position capped at the size,
                        // never backward, whether or not a section was removed.
                        let new_boundary = journal.bounds().start;
                        let want = boundary.max((*min_pos).min(size));
                        assert_eq!(
                            new_boundary, want,
                            "prune to {min_pos} moved boundary {boundary} -> {new_boundary}"
                        );

                        // The returned bool reports removed sections. A prune removes sections
                        // exactly when the new boundary's section starts past the old one's.
                        let floor = section_floor(new_boundary, params.items_per_section);
                        let removed = floor > section_floor(boundary, params.items_per_section);
                        assert_eq!(
                            pruned, removed,
                            "prune returned {pruned} with boundary {boundary} -> {new_boundary}"
                        );

                        // A prune that removes sections syncs and awaits all buffered data before
                        // it releases any, so it pins the pre-prune size and content like a commit
                        // whether or not the deletion succeeds. A prune that removes nothing
                        // performs no sync and leaves the durable bounds unchanged.
                        if pruned {
                            expected.committed(size);

                            // The deletion parks, so recovery may find any released section until
                            // a release completes it.
                            expected.may_prune(floor);
                            parked = Some(floor);
                        }
                        Ok(journal)
                    }
                    Err(err) => Err(err),
                };
                match outcome {
                    Ok(journal) => journal,
                    Err(err) => {
                        assert!(
                            !matches!(err, Error::Corruption(_)),
                            "prune reported corruption mid-cycle: {err:?}"
                        );

                        // A failed prune advances the recovered boundary at most to the section
                        // floor, and earlier parked deletions only reach floors below it. The
                        // instance is unusable after the failure, so the cycle ends here as a
                        // crash with the boundary anywhere in that range.
                        let ceiling = section_floor((*min_pos).min(size), params.items_per_section);
                        expected.may_prune(ceiling);
                        return;
                    }
                }
            }

            JournalOperation::ReleaseRemovals => {
                // Parked deletions run oldest first under remove faults, so one can stop after
                // removing only some of its blobs, and the ones behind it remove nothing. Each
                // prune already admitted every floor up to its own, so a failure ends the cycle
                // as a crash with the boundary anywhere in that range.
                *faults.write() = params.prune_fault_config();
                let released = release_removals(ctx, journal, expected, &mut parked).await;
                *faults.write() = params.fault_config();
                match released {
                    Some(journal) => journal,
                    None => return,
                }
            }

            JournalOperation::Replay { buffer, start_pos } => {
                // The clamped replay must return the full suffix matching `read()`. Replay
                // is a pure read over successfully written data, so any error is a real bug.
                let bounds = journal.bounds();
                let clamped = bounds.start + (*start_pos % (bounds.end - bounds.start + 1));
                let items = journal
                    .replay(clamped, NZUsize!(*buffer))
                    .await
                    .unwrap_or_else(|e| {
                        panic!(
                            "in-bounds replay at {clamped} (bounds [{}, {})) returned {e:?}",
                            bounds.start, bounds.end
                        )
                    });
                assert_replay_suffix(&items, clamped, &bounds);

                // Cross-check replayed values through the independent random-read path.
                for (pos, item) in &items {
                    let via_read = journal
                        .read(*pos)
                        .await
                        .unwrap_or_else(|e| panic!("read({pos}) cross-check during replay: {e:?}"));
                    assert_eq!(*item, via_read, "replay/read divergence at {pos}");
                }

                // The raw start separately exercises replay bounds validation.
                assert_raw_replay(
                    journal.replay(*start_pos, NZUsize!(*buffer)).await,
                    *start_pos,
                    &bounds,
                );
                journal
            }

            // `split_into_cycles` strips the cycle markers. A stray one defensively ends the
            // cycle.
            JournalOperation::Crash
            | JournalOperation::Reset { .. }
            | JournalOperation::CrashAtMost { .. } => return,
        };
    }
}

/// How a cycle's clean recovery reopens the crashed journal.
#[derive(Clone, Copy)]
enum Recovery {
    /// Ordinary `init` of whatever the crash left.
    Init,
    /// The between-cycle faulted attempt ran `init_at_size(target)`, so a staged clear may have
    /// crashed anywhere. With `complete`, the recovery reruns `init_at_size(target)` and must
    /// land at exactly `target..target`. Otherwise it runs `init`, which must observe either
    /// the prior state (the clear intent never became durable) or the completed reset (a
    /// durable intent finished during `init`), never a mix.
    Reset { target: u64, complete: bool },
    /// The between-cycle faulted attempt ran `init_at_most` on the crashed image, so its
    /// truncation may have crashed anywhere. The recovery reruns `init_at_most` at the same cap
    /// and must land within [Expected::capped]. `size` is the marker's raw value, resolved
    /// against the crash-time bounds by [Expected::bounded_target].
    AtMost { size: u64 },
}

/// The initializer a between-cycle faulted attempt runs on the crashed image.
#[derive(Clone, Copy)]
enum Attempt {
    Init,
    Reset(u64),
    AtMost(u64),
}

/// One crash cycle: how to recover the crashed journal and the ops to run before the next crash.
#[derive(Clone)]
struct Cycle {
    recovery: Recovery,
    ops: Vec<JournalOperation>,
}

/// Run one crash cycle: recover per `cycle.recovery`, check the recovered state, run the ops under
/// faults, then crash (drop). Returns the `Expected` and checkpoint for the next cycle.
fn run_cycle<J: FuzzJournal + Send + 'static>(
    runner: deterministic::Runner,
    expected: Expected,
    cycle: Cycle,
    partition: String,
    params: Params,
) -> (Expected, deterministic::Checkpoint)
where
    J::Config: Send,
{
    runner.start_and_recover(move |ctx| async move {
        let ctx = DeferredRemoveContext::new(ctx).0;

        // Recover with faults disabled to obtain clean ground truth.
        *ctx.inner.storage_fault_config().write() = deterministic::FaultConfig::default();
        let cfg = J::config(&partition, &params);
        let journal = match cycle.recovery {
            Recovery::Init => {
                let journal = J::init(ctx.child("journal"), cfg)
                    .await
                    .expect("recovery should succeed without panic");
                assert_matches_expected(&journal, &expected).await;
                journal
            }

            // A clean reset lands at exactly `target..target` no matter what the crashed
            // `init_at_size` attempt left behind.
            Recovery::Reset {
                target,
                complete: true,
            } => {
                let journal = J::init_at_size(ctx.child("journal"), cfg, target)
                    .await
                    .expect("clean init_at_size should succeed");
                assert_matches_expected(&journal, &Expected::reset(target)).await;
                journal
            }

            // Ordinary `init` after the crashed `init_at_size` attempt: the staged-clear
            // contract allows exactly the prior state or the completed reset.
            Recovery::Reset {
                target,
                complete: false,
            } => {
                let journal = J::init(ctx.child("journal"), cfg)
                    .await
                    .expect("recovery should succeed without panic");
                if journal.bounds() == (target..target) {
                    assert_matches_expected(&journal, &Expected::reset(target)).await;
                } else {
                    assert_matches_expected(&journal, &expected).await;
                }
                journal
            }

            // A clean bounded recovery caps whatever the crash and the faulted bounded attempt
            // left, keeping every durable position below the cap.
            Recovery::AtMost { size } => {
                let target = expected.bounded_target(size);
                let journal = J::init_at_most(ctx.child("journal"), cfg, target)
                    .await
                    .expect("clean init_at_most should succeed");
                assert_matches_expected(&journal, &expected.capped(target)).await;
                journal
            }
        };

        // Rebase the next operation cycle on the state verified during clean recovery.
        let mut expected = to_expected(&journal).await;

        // Faults on for the operation phase. Returning drops the journal (the crash).
        *ctx.inner.storage_fault_config().write() = params.fault_config();
        run_ops(
            &ctx,
            journal,
            &mut expected,
            &cycle.ops,
            params,
            J::config(&partition, &params),
        )
        .await;
        expected
    })
}

/// Attempt journal recovery under storage faults and return its crash checkpoint.
///
/// Each restart draws fresh fault selectors from the runtime rng carried by the
/// checkpoint, so a multi-cycle run can hit a different mutation class (write, sync,
/// resize, or remove) at each recovery. [Attempt::Reset] runs `init_at_size(target)`
/// instead of `init`, planting a staged clear that the crash can interrupt anywhere: before
/// the intent is durable, mid-clear, or after completion. [Attempt::AtMost] runs
/// `init_at_most(target)` on the crashed image, so its truncation can crash anywhere.
fn faulted_restart<J: FuzzJournal + Send + 'static>(
    checkpoint: deterministic::Checkpoint,
    partition: String,
    params: Params,
    attempt: Attempt,
) -> deterministic::Checkpoint
where
    J::Config: Send,
{
    faulted_recovery(checkpoint, move |ctx| {
        let partition = partition.clone();
        async move {
            let cfg = J::config(&partition, &params);
            let ctx = DeferredRemoveContext::new(ctx.child("faulted_recovery")).0;
            match attempt {
                Attempt::Init => J::init(ctx, cfg).await,
                Attempt::Reset(target) => J::init_at_size(ctx, cfg, target).await,
                Attempt::AtMost(target) => J::init_at_most(ctx, cfg, target).await,
            }
        }
    })
}

/// Split the operation stream into one [Cycle] per crash, cutting at each `Crash`, `Reset` or
/// `CrashAtMost` marker. A `Reset` marker selects `init_at_size` recovery for the cycle that
/// follows it, and a `CrashAtMost` marker selects `init_at_most` recovery.
/// Always returns at least one cycle (possibly with no ops), so a bare recovery is still
/// exercised.
fn split_into_cycles(ops: &[JournalOperation]) -> Vec<Cycle> {
    let mut cycles = Vec::new();
    let mut current = Vec::new();
    let mut recovery = Recovery::Init;
    for op in ops {
        let next = match op {
            JournalOperation::Crash => Recovery::Init,
            JournalOperation::Reset { size, complete } => Recovery::Reset {
                target: size % MAX_RESET_SIZE,
                complete: *complete,
            },
            JournalOperation::CrashAtMost { size } => Recovery::AtMost { size: *size },
            _ => {
                current.push(op.clone());
                continue;
            }
        };
        cycles.push(Cycle {
            recovery,
            ops: std::mem::take(&mut current),
        });
        recovery = next;
    }
    cycles.push(Cycle {
        recovery,
        ops: current,
    });
    cycles
}

fn run<J: FuzzJournal + Send + 'static>(input: FuzzInput, tag: &str)
where
    J::Config: Send,
{
    // Carry the fuzzed storage geometry and mutation-fault rates through every restart.
    let params = Params {
        page_size: NonZeroU16::new(input.page_size).unwrap(),
        page_cache_size: NonZeroUsize::new(input.page_cache_size).unwrap(),
        items_per_section: input.items_per_section,
        write_buffer: NonZeroUsize::new(input.write_buffer).unwrap(),
        replay_buffer: NonZeroUsize::new(input.replay_buffer).unwrap(),
        write_config: input.write_config,
        sync_rate: input.sync_failure_rate,
        resize_rate: input.resize_failure_rate,
        partial_resize_rate: input.partial_resize_rate,
        remove_rate: input.remove_failure_rate,
    };
    let partition = format!("crash-recovery-{tag}");
    let cycles = split_into_cycles(&input.operations);

    // First cycle starts from a fresh runtime and recovers an empty journal, so the expectation is
    // empty too.
    let cfg = deterministic::Config::default().with_rng(input.entropy);
    let mut runner = deterministic::Runner::new(cfg);
    let mut expected = Expected::default();

    // Alternate clean recovery and modeled operations with a faulted restart attempt.
    for (i, cycle) in cycles.iter().enumerate() {
        let (next, checkpoint) =
            run_cycle::<J>(runner, expected, cycle.clone(), partition.clone(), params);
        expected = next;

        // The faulted attempt before a reset or bounded cycle runs that initializer itself, so
        // its staged clear or truncation can crash at any point.
        let attempt = match cycles.get(i + 1).map(|cycle| cycle.recovery) {
            Some(Recovery::Reset { target, .. }) => Attempt::Reset(target),
            Some(Recovery::AtMost { size }) => Attempt::AtMost(expected.bounded_target(size)),
            _ => Attempt::Init,
        };
        let checkpoint = faulted_restart::<J>(checkpoint, partition.clone(), params, attempt);
        runner = deterministic::Runner::from(checkpoint);
    }

    // Final fault-free phase: verify the last recovery, then append, sync, drop, and reopen a
    // sentinel to prove the synced state survives restart.
    runner.start(move |ctx| async move {
        let ctx = DeferredRemoveContext::new(ctx).0;
        *ctx.inner.storage_fault_config().write() = deterministic::FaultConfig::default();
        let journal = J::init(ctx.child("journal_final"), J::config(&partition, &params))
            .await
            .expect("final recovery must succeed");
        assert_matches_expected(&journal, &expected).await;

        // Append a sentinel and sync it, pinning the exact durable state.
        let mut expected = to_expected(&journal).await;
        let size = journal.size().await;
        let sentinel = Item::from([0xEFu8; ITEM_SIZE]);
        let (journal, pos) = journal
            .append(sentinel.clone())
            .await
            .expect("final append");
        assert_eq!(pos, size);
        expected.appended(sentinel.clone());
        let journal = journal.sync().await.expect("final sync");
        expected.committed(journal.bounds().end);
        drop(journal);

        // Reopen and confirm the synced sentinel survived the restart.
        let journal = J::init(
            ctx.child("journal_final_verify"),
            J::config(&partition, &params),
        )
        .await
        .expect("final reopen should succeed");
        assert_matches_expected(&journal, &expected).await;
        assert_eq!(
            journal.read(pos).await.expect("final read"),
            sentinel,
            "final sentinel readback mismatch"
        );
        journal.destroy().await.expect("destroy");
    });
}

fn fuzz(input: FuzzInput) {
    match input.journal_type {
        JournalType::Fixed => run::<FixedJournal<Context, Item>>(input, "fixed"),
        JournalType::Variable => run::<VariableJournal<Context, Item>>(input, "variable"),
    }
}

#[cfg(not(test))]
fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

#[cfg(test)]
mod tests {
    use super::*;

    fn regression_params(write_config: deterministic::WriteConfig) -> Params {
        // The large write buffer keeps appends in memory until start_sync. Only writes are
        // faulted, so the regression isolates the first flush from later durability steps.
        Params {
            page_size: NonZeroU16::new(44).unwrap(),
            page_cache_size: NZUsize!(1),
            items_per_section: 1_000,
            write_buffer: NZUsize!(2_048),
            replay_buffer: NZUsize!(2_048),
            write_config,
            sync_rate: probability!(0.0),
            resize_rate: probability!(0.0),
            partial_resize_rate: probability!(0.0),
            remove_rate: probability!(0.0),
        }
    }

    /// Run `ops` under the faults in `params`, then recover without faults and check the
    /// recovered journal against the model.
    fn assert_recovery<J: FuzzJournal + Send + 'static>(
        partition: &'static str,
        params: Params,
        ops: Vec<JournalOperation>,
    ) -> Expected
    where
        J::Config: Send,
    {
        // Arm mutation faults after clean initialization, then crash when the operation run ends.
        let (expected, checkpoint) =
            deterministic::Runner::default().start_and_recover(move |ctx| async move {
                let ctx = DeferredRemoveContext::new(ctx).0;
                let journal = J::init(ctx.child("journal"), J::config(partition, &params))
                    .await
                    .unwrap();
                let mut expected = Expected::default();
                *ctx.inner.storage_fault_config().write() = params.fault_config();
                run_ops(
                    &ctx,
                    journal,
                    &mut expected,
                    &ops,
                    params,
                    J::config(partition, &params),
                )
                .await;
                expected
            });

        // Recover the crashed image without faults and verify the retained model.
        deterministic::Runner::from(checkpoint).start(move |ctx| async move {
            let ctx = DeferredRemoveContext::new(ctx).0;
            *ctx.inner.storage_fault_config().write() = deterministic::FaultConfig::default();
            let journal = J::init(ctx.child("journal_recovery"), J::config(partition, &params))
                .await
                .unwrap();
            assert_matches_expected(&journal, &expected).await;
            journal.destroy().await.unwrap();
            expected
        })
    }

    /// A failed flush inside `start_sync` ends the cycle, and recovery keeps the model.
    fn regression_failed_start_sync_flush<J: FuzzJournal + Send + 'static>(
        partition: &'static str,
        write_config: deterministic::WriteConfig,
    ) where
        J::Config: Send,
    {
        // The appends fit in the write buffer, so the flush inside start_sync is the first write.
        let mut ops: Vec<_> = (0u8..12)
            .map(|value| JournalOperation::Append {
                value: [value; ITEM_SIZE],
            })
            .collect();
        ops.push(JournalOperation::StartSync { hold: false });

        // The failed call ends the cycle before this append.
        ops.push(JournalOperation::Append {
            value: [12; ITEM_SIZE],
        });
        let expected = assert_recovery::<J>(partition, regression_params(write_config), ops);
        assert_eq!(
            expected.max_size, 12,
            "append after a failed start_sync ran"
        );
    }

    #[test]
    fn fixed_failed_start_sync_flush() {
        regression_failed_start_sync_flush::<FixedJournal<Context, Item>>(
            "fixed_failed_start_sync_flush",
            deterministic::WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.0),
                mode: deterministic::PartialWriteMode::Prefix,
            },
        );
    }

    #[test]
    fn variable_failed_start_sync_flush() {
        regression_failed_start_sync_flush::<VariableJournal<Context, Item>>(
            "variable_failed_start_sync_flush",
            deterministic::WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.0),
                mode: deterministic::PartialWriteMode::Prefix,
            },
        );
    }

    #[test]
    fn fixed_partially_retained_failed_start_sync_flush() {
        regression_failed_start_sync_flush::<FixedJournal<Context, Item>>(
            "fixed_partially_retained_failed_start_sync_flush",
            deterministic::WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.5),
                mode: deterministic::PartialWriteMode::Subset,
            },
        );
    }

    #[test]
    fn fixed_prefix_retained_failed_start_sync_flush() {
        regression_failed_start_sync_flush::<FixedJournal<Context, Item>>(
            "fixed_prefix_retained_failed_start_sync_flush",
            deterministic::WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.5),
                mode: deterministic::PartialWriteMode::Prefix,
            },
        );
    }

    /// A bounded reopen accepts every cap from the oldest retained position, including caps below
    /// the live boundary and caps chosen while no position is readable, and rejects a cap below
    /// the oldest retained position without changing the journal.
    fn regression_bounded_reopen_below_boundary<J: FuzzJournal + Send + 'static>(
        partition: &'static str,
    ) where
        J::Config: Send,
    {
        let params = Params {
            items_per_section: 4,
            ..regression_params(deterministic::WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.0),
                mode: deterministic::PartialWriteMode::Prefix,
            })
        };
        let appends: Vec<_> = (0u8..6)
            .map(|value| JournalOperation::Append {
                value: [value; ITEM_SIZE],
            })
            .collect();

        // Pruning to 3 removes no section, so positions 0 through 2 are retained but unreadable.
        // The clamped cap is 2, below the live boundary.
        let mut ops = appends.clone();
        ops.extend([
            JournalOperation::Prune { min_pos: 3 },
            JournalOperation::ReopenAtMost { size: 2 },
            JournalOperation::Read { pos: 1 },
        ]);
        let expected = assert_recovery::<J>(partition, params, ops);
        assert_eq!((expected.durable_prune, expected.max_prune), (0, 0));
        assert_eq!((expected.durable_len, expected.max_size), (2, 2));

        // Pruning to 6 removes the first section and leaves no position readable, while positions
        // 4 and 5 are retained. The clamped cap is 5.
        let mut ops = appends.clone();
        ops.extend([
            JournalOperation::Prune { min_pos: 6 },
            JournalOperation::ReopenAtMost { size: 1 },
            JournalOperation::Read { pos: 4 },
        ]);
        let expected = assert_recovery::<J>(partition, params, ops);
        assert_eq!((expected.durable_prune, expected.max_prune), (4, 4));
        assert_eq!((expected.durable_len, expected.max_size), (5, 5));

        // The raw cap 0 is below the oldest retained position 4. The rejection ends the cycle
        // before the append and leaves both retained positions in place.
        let mut ops = appends;
        ops.extend([
            JournalOperation::Prune { min_pos: 6 },
            JournalOperation::ReopenAtMost { size: 0 },
            JournalOperation::Append {
                value: [6; ITEM_SIZE],
            },
        ]);
        let expected = assert_recovery::<J>(partition, params, ops);
        assert_eq!((expected.durable_prune, expected.max_prune), (4, 4));
        assert_eq!((expected.durable_len, expected.max_size), (6, 6));
    }

    #[test]
    fn fixed_bounded_reopen_below_boundary() {
        regression_bounded_reopen_below_boundary::<FixedJournal<Context, Item>>(
            "fixed_bounded_reopen_below_boundary",
        );
    }

    #[test]
    fn variable_bounded_reopen_below_boundary() {
        regression_bounded_reopen_below_boundary::<VariableJournal<Context, Item>>(
            "variable_bounded_reopen_below_boundary",
        );
    }

    /// A prune inside the oldest section raises the live boundary without removing a section, so
    /// recovery restores the section start. A later prune past the section releases it, and a
    /// crash before its deletion runs may recover it. Once the deletion runs, the recovered
    /// boundary moves to the next section.
    fn regression_prune_within_section<J: FuzzJournal + Send + 'static>(partition: &'static str)
    where
        J::Config: Send,
    {
        let params = Params {
            items_per_section: 4,
            ..regression_params(deterministic::WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.0),
                mode: deterministic::PartialWriteMode::Prefix,
            })
        };
        let mut ops: Vec<_> = (0u8..6)
            .map(|value| JournalOperation::Append {
                value: [value; ITEM_SIZE],
            })
            .collect();
        ops.extend([
            JournalOperation::Prune { min_pos: 1 },
            JournalOperation::Sync,
            JournalOperation::Read { pos: 0 },
        ]);
        let expected = assert_recovery::<J>(partition, params, ops.clone());
        assert_eq!((expected.durable_prune, expected.max_prune), (0, 0));

        ops.extend([
            JournalOperation::Prune { min_pos: 5 },
            JournalOperation::Sync,
        ]);
        let expected = assert_recovery::<J>(partition, params, ops.clone());
        assert_eq!((expected.durable_prune, expected.max_prune), (0, 4));

        ops.push(JournalOperation::ReleaseRemovals);
        let expected = assert_recovery::<J>(partition, params, ops);
        assert_eq!((expected.durable_prune, expected.max_prune), (4, 4));
    }

    #[test]
    fn fixed_prune_within_section() {
        regression_prune_within_section::<FixedJournal<Context, Item>>(
            "fixed_prune_within_section",
        );
    }

    #[test]
    fn variable_prune_within_section() {
        regression_prune_within_section::<VariableJournal<Context, Item>>(
            "variable_prune_within_section",
        );
    }

    /// A prune whose blob deletion fails returns `Ok` and reports the failure through its
    /// completion once the deletion runs, so the model treats the prune as failed. The prune
    /// synced every item before it released the blob, so all six stay durable. The durable floor
    /// stays at 0, and the recovered boundary may land anywhere up to the end of the released blob.
    fn regression_prune_with_failed_removal<J: FuzzJournal + Send + 'static>(
        partition: &'static str,
    ) where
        J::Config: Send,
    {
        let params = Params {
            items_per_section: 4,
            remove_rate: probability!(1.0),
            ..regression_params(deterministic::WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.0),
                mode: deterministic::PartialWriteMode::Prefix,
            })
        };
        let mut ops: Vec<_> = (0u8..6)
            .map(|value| JournalOperation::Append {
                value: [value; ITEM_SIZE],
            })
            .collect();
        ops.extend([
            JournalOperation::Prune { min_pos: 5 },
            JournalOperation::ReleaseRemovals,
        ]);
        let expected = assert_recovery::<J>(partition, params, ops);
        assert_eq!((expected.durable_prune, expected.max_prune), (0, 4));
        assert_eq!(expected.durable_len, 6);
    }

    #[test]
    fn fixed_prune_with_failed_removal() {
        regression_prune_with_failed_removal::<FixedJournal<Context, Item>>(
            "fixed_prune_with_failed_removal",
        );
    }

    #[test]
    fn variable_prune_with_failed_removal() {
        regression_prune_with_failed_removal::<VariableJournal<Context, Item>>(
            "variable_prune_with_failed_removal",
        );
    }

    #[test]
    fn fuzz_driver_sync_and_recover() {
        let bytes = [0u8; 4_096];
        for journal_type in [JournalType::Fixed, JournalType::Variable] {
            let mut input = FuzzInput::arbitrary(&mut Unstructured::new(&bytes)).unwrap();
            input.journal_type = journal_type;
            input.operations = vec![
                JournalOperation::Append {
                    value: [1; ITEM_SIZE],
                },
                JournalOperation::StartSync { hold: true },
                JournalOperation::Append {
                    value: [2; ITEM_SIZE],
                },
                JournalOperation::Sync,
                JournalOperation::Read { pos: 0 },
                JournalOperation::Replay {
                    buffer: 2_048,
                    start_pos: 0,
                },
                JournalOperation::Crash,
            ];
            fuzz(input);
        }
    }
}
