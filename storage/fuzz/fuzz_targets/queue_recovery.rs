#![cfg_attr(not(test), no_main)]

//! Fuzz test for queue crash recovery and durability guarantees.
//!
//! Tests that:
//! - Enqueued items survive crashes
//! - Unacknowledged items are re-delivered after recovery
//! - Acknowledged items (once committed) may or may not be re-delivered after crash
//! - Queue state is consistent after recovery
//! - The reader delivers and accepts acknowledgements only for items published by a successful
//!   commit or sync
//! - After a failed operation drops the queue, the reader delivers every unacknowledged published
//!   item and then returns `None`
//!
//! The operation phase runs under write and sync fault injection. The deletion each Sync's internal
//! prune submits parks until a `ReleaseRemovals` op runs every parked deletion oldest first, so
//! later operations and the crash can happen while a deletion is pending, and the crash drops the
//! deletions still parked. Remove faults are armed only while parked deletions run, so a deletion
//! can fail after removing whole sections and strand a partially pruned image. Between the crash
//! and the clean verification, a chain of faulted recovery attempts reopens the queue under fresh
//! faults, each crashing into the next.

use arbitrary::Arbitrary;
use commonware_runtime::{
    Runner, Supervisor as _, buffer::paged::CacheRef, deterministic, mocks::DeferredRemoveContext,
};
use commonware_storage::queue::{Config, Error, Queue, Reader};
use commonware_storage_fuzz::{
    bounded_buffer, bounded_items, bounded_nonzero_rate, bounded_page_cache_size,
    bounded_page_size, faulted_recovery,
};
use commonware_utils::{Entropy, Probability};
#[cfg(not(test))]
use libfuzzer_sys::fuzz_target;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
};

/// Item size for queue entries (32 bytes like a hash digest).
const ITEM_SIZE: usize = 32;

/// The operation phase's storage. Every deletion parks until [QueueOperation::ReleaseRemovals]
/// runs it, and the crash drops the deletions still parked.
type Context = DeferredRemoveContext<deterministic::Context>;

/// Operations that can be performed on the queue.
#[derive(Arbitrary, Debug, Clone)]
enum QueueOperation {
    /// Enqueue a new item with the given value (repeated to fill ITEM_SIZE).
    Enqueue { value: u8 },
    /// Append a new item without committing (not durable until Commit).
    Append { value: u8 },
    /// Commit appended items to disk.
    Commit,
    /// Dequeue and acknowledge the next item.
    DequeueAndAck,
    /// Dequeue without acknowledging (item should be re-delivered on recovery).
    DequeueNoAck,
    /// Acknowledge a specific position offset from ack_floor.
    AckOffset { offset: u8 },
    /// Acknowledge all items up to a position.
    AckUpToOffset { offset: u8 },
    /// Sync the queue (commit and prune).
    Sync,
    /// Run every parked deletion.
    ReleaseRemovals,
    /// Reset read position to ack floor.
    Reset,
}

/// Fuzz input containing fault injection parameters and operations.
#[derive(Arbitrary, Debug)]
struct FuzzInput {
    /// Page size for the page cache.
    #[arbitrary(with = bounded_page_size)]
    page_size: u16,
    /// Number of pages in the page cache.
    #[arbitrary(with = bounded_page_cache_size)]
    page_cache_size: usize,
    /// Items per section.
    #[arbitrary(with = bounded_items)]
    items_per_section: u64,
    /// Write buffer size.
    #[arbitrary(with = bounded_buffer)]
    write_buffer: usize,
    /// Replay buffer size.
    #[arbitrary(with = bounded_buffer)]
    replay_buffer: usize,
    /// Failure rate for sync operations (0, 1].
    #[arbitrary(with = bounded_nonzero_rate)]
    sync_failure_rate: Probability,
    /// Failure and byte-retention configuration for write operations.
    write_config: deterministic::WriteConfig,
    /// Remove failure rate (percent) armed only while parked deletions run, sampled per blob
    /// removal so a deletion can stop after removing only some sections.
    remove_failure: u8,
    /// Sequence of operations to execute.
    operations: Vec<QueueOperation>,
    /// Byte stream driving the runtime rng: all in-run randomness, fault sampling, and the
    /// faulted recovery chain's depth and shapes.
    entropy: Entropy,
}

/// Tracking state for verifying recovery.
///
/// Note: Reader ack state is NOT persisted. On restart, `ack_floor` equals
/// `journal.bounds().start`, the start of the oldest retained section. Items that
/// were acked in memory but whose section was not removed will be re-delivered.
#[derive(Debug, Clone)]
struct RecoveryState {
    /// Items that were successfully enqueued or committed (position -> value).
    ///
    /// Every successful commit or sync publishes the whole appended prefix and a failed operation
    /// publishes nothing, so these are exactly the positions `[0, published)` visible to the
    /// reader.
    committed: BTreeMap<u64, u8>,

    /// Items whose covering operation failed (position -> value). Every append
    /// targets the queue size at call time, so a failed operation's bytes can only
    /// become durable at its predicted position.
    pending: BTreeMap<u64, u8>,

    /// Current in-memory ack floor (lost on crash).
    current_ack_floor: u64,

    /// Items that were appended but not yet committed (position -> value).
    /// These are invisible to the reader and may be lost on crash. On commit,
    /// they move to `committed`.
    uncommitted: BTreeMap<u64, u8>,

    /// Start of the oldest section retained once every deletion completed.
    /// Recovery reports this position as the ack floor.
    synced_boundary: u64,

    /// Start of the oldest section retained after the last successful Sync. `synced_boundary`
    /// reaches it once that Sync's deletion completes.
    released_boundary: u64,

    /// Whether we observed a mutable storage error during the operation phase.
    ///
    /// The failed operation's suffix is uncertain, but earlier committed items remain durable.
    saw_mutable_error: bool,
}

impl RecoveryState {
    fn new() -> Self {
        Self {
            committed: BTreeMap::new(),
            pending: BTreeMap::new(),
            current_ack_floor: 0,
            uncommitted: BTreeMap::new(),
            synced_boundary: 0,
            released_boundary: 0,
            saw_mutable_error: false,
        }
    }

    fn mark_mutable_error(&mut self) {
        self.saw_mutable_error = true;
    }

    fn saw_mutable_error(&self) -> bool {
        self.saw_mutable_error
    }

    fn enqueue_succeeded(&mut self, pos: u64, value: u8) {
        // Enqueue does append + commit, so success means it's durable at `pos`.
        self.committed.insert(pos, value);
    }

    fn enqueue_failed(&mut self, pos: u64, value: u8) {
        // Enqueue may have partially succeeded (append but not commit).
        // Track the item as pending because it may or may not be persisted.
        self.pending.insert(pos, value);
    }

    fn append_succeeded(&mut self, pos: u64, value: u8) {
        // Append establishes no durability, so the item stays uncommitted until a commit.
        self.uncommitted.insert(pos, value);
    }

    fn append_failed(&mut self, pos: u64, value: u8) {
        self.pending.insert(pos, value);
    }

    fn commit_succeeded(&mut self) {
        // All uncommitted items are now durable.
        let uncommitted = std::mem::take(&mut self.uncommitted);
        for (pos, value) in uncommitted {
            self.committed.insert(pos, value);
        }
    }

    fn commit_failed(&mut self) {
        // Uncommitted items remain uncommitted. They may or may not be durable,
        // so move them to pending.
        let uncommitted = std::mem::take(&mut self.uncommitted);
        for (pos, value) in uncommitted {
            self.pending.insert(pos, value);
        }
    }

    fn update_ack_floor(&mut self, ack_floor: u64) {
        self.current_ack_floor = ack_floor;
    }

    /// Record the start of the oldest section retained after a successful Sync,
    /// mirroring the journal's removal: the target section is capped to the tail
    /// section, and the retained start never regresses.
    fn sync_succeeded(&mut self, ack_floor: u64, size: u64, items_per_section: u64) {
        let min_blob = (ack_floor / items_per_section).min(size / items_per_section);
        self.released_boundary = self.released_boundary.max(min_blob * items_per_section);
    }

    /// Record that every parked deletion completed.
    fn removals_completed(&mut self) {
        self.synced_boundary = self.released_boundary;
    }

    /// Returns the number of items published to the reader.
    fn published(&self) -> u64 {
        self.committed.len() as u64
    }

    /// Returns the expected item content at a recovered position, if tracked.
    fn expected_item(&self, pos: u64) -> Option<u8> {
        self.committed
            .get(&pos)
            .or_else(|| self.uncommitted.get(&pos))
            .or_else(|| self.pending.get(&pos))
            .copied()
    }

    /// Returns the minimum size we expect after recovery.
    fn min_recovered_size(&self) -> u64 {
        self.committed.len() as u64
    }

    /// Returns the maximum size we expect after recovery.
    fn max_recovered_size(&self) -> u64 {
        (self.committed.len() + self.pending.len() + self.uncommitted.len()) as u64
    }
}

fn make_item(value: u8) -> Vec<u8> {
    vec![value; ITEM_SIZE]
}

/// Check that an item the reader delivered during the operation phase was published and holds
/// its committed content.
fn check_delivery(state: &RecoveryState, pos: u64, item: &[u8]) {
    let published = state.published();
    assert!(
        pos < published,
        "reader delivered position {pos} beyond the published size {published}",
    );
    let value = state.committed[&pos];
    assert!(
        item == make_item(value),
        "reader delivered wrong content at position {pos}",
    );
}

/// Drain the reader after the queue is gone, checking that it delivers exactly the unacknowledged
/// published items and then returns `None`.
async fn drain_after_drop(reader: &mut Reader<Context, Vec<u8>>, state: &RecoveryState) {
    reader.reset();
    let ack_floor = reader.ack_floor();
    let mut delivered = BTreeSet::new();
    while let Some((pos, item)) = reader
        .recv()
        .await
        .expect("read of a published item failed after the queue was dropped")
    {
        check_delivery(state, pos, &item);
        assert!(
            !reader.is_acked(pos),
            "reader delivered acknowledged position {pos}",
        );
        assert!(
            delivered.insert(pos),
            "reader delivered position {pos} twice"
        );
    }

    // Every published position at or above the floor is either acknowledged or delivered.
    for pos in ack_floor..state.published() {
        assert!(
            reader.is_acked(pos) != delivered.contains(&pos),
            "published position {pos} was neither acknowledged nor delivered after the queue \
             was dropped",
        );
    }
}

/// Run operations on the queue, tracking state for recovery verification. Once the queue is gone,
/// consumed by a failed operation or dropped after the last one, the reader must finish its
/// published items.
async fn run_operations(
    queue: Queue<Context, Vec<u8>>,
    mut reader: Reader<Context, Vec<u8>>,
    operations: &[QueueOperation],
    items_per_section: u64,
    ctx: &Context,
    op_faults: &deterministic::FaultConfig,
    release_faults: &deterministic::FaultConfig,
) -> RecoveryState {
    let state = apply_operations(
        queue,
        &mut reader,
        operations,
        items_per_section,
        ctx,
        op_faults,
        release_faults,
    )
    .await;
    drain_after_drop(&mut reader, &state).await;
    state
}

/// Apply operations until one fails, tracking state for recovery verification.
async fn apply_operations(
    mut queue: Queue<Context, Vec<u8>>,
    reader: &mut Reader<Context, Vec<u8>>,
    operations: &[QueueOperation],
    items_per_section: u64,
    ctx: &Context,
    op_faults: &deterministic::FaultConfig,
    release_faults: &deterministic::FaultConfig,
) -> RecoveryState {
    let faults = ctx.inner.storage_fault_config();
    let mut state = RecoveryState::new();

    for op in operations {
        queue = match op {
            QueueOperation::Enqueue { value } => {
                let item = make_item(*value);
                let pos = queue.size();
                match queue.enqueue(&item).await {
                    Ok((queue, pos)) => {
                        // enqueue = append + commit, so success means ALL
                        // previously uncommitted items are now durable too.
                        state.commit_succeeded();
                        state.enqueue_succeeded(pos, *value);
                        queue
                    }
                    Err(_) => {
                        state.enqueue_failed(pos, *value);
                        state.mark_mutable_error();
                        break;
                    }
                }
            }

            QueueOperation::Append { value } => {
                let item = make_item(*value);
                let pos = queue.size();
                match queue.append(&item).await {
                    Ok((queue, pos)) => {
                        state.append_succeeded(pos, *value);
                        queue
                    }
                    Err(_) => {
                        state.append_failed(pos, *value);
                        state.mark_mutable_error();
                        break;
                    }
                }
            }

            QueueOperation::Commit => match queue.commit().await {
                Ok(queue) => {
                    state.commit_succeeded();
                    queue
                }
                Err(_) => {
                    state.commit_failed();
                    state.mark_mutable_error();
                    break;
                }
            },

            QueueOperation::DequeueAndAck => {
                // Reads are never fault-injected and every prior mutable op
                // succeeded, so a dequeue error here can only be a real bug.
                let dequeued = reader
                    .try_recv()
                    .await
                    .expect("dequeue failed on successfully written data");
                match dequeued {
                    Some((pos, item)) => {
                        check_delivery(&state, pos, &item);

                        // Ack of a just-dequeued position is in-memory bookkeeping on a
                        // published position, so it has no legal way to fail.
                        reader.ack(pos).expect("ack of dequeued position failed");
                        assert!(reader.is_acked(pos), "acked position {pos} is not acked");
                        state.update_ack_floor(reader.ack_floor());
                    }
                    None => assert!(
                        reader.read_position() == state.published(),
                        "reader returned None before reading every published item",
                    ),
                }
                queue
            }

            QueueOperation::DequeueNoAck => {
                // Dequeue without acking. The unacked item must be re-delivered on recovery.
                let dequeued = reader
                    .try_recv()
                    .await
                    .expect("dequeue failed on successfully written data");
                match dequeued {
                    Some((pos, item)) => check_delivery(&state, pos, &item),
                    None => assert!(
                        reader.read_position() == state.published(),
                        "reader returned None before reading every published item",
                    ),
                }
                queue
            }

            QueueOperation::AckOffset { offset } => {
                let size = queue.size();
                let ack_floor = reader.ack_floor();
                if size > ack_floor {
                    let range = size - ack_floor;
                    let pos = ack_floor + (*offset as u64 % range);
                    let published = state.published();
                    if pos < published {
                        // Ack is in-memory bookkeeping and the position is published, so an
                        // error here is a real bug, never an injected fault.
                        reader.ack(pos).expect("ack of published position failed");
                        assert!(reader.is_acked(pos), "acked position {pos} is not acked");
                        state.update_ack_floor(reader.ack_floor());
                    } else {
                        // Appended items stay out of range until a commit or sync publishes
                        // them.
                        let err = reader
                            .ack(pos)
                            .expect_err("ack of an unpublished position succeeded");
                        assert!(
                            matches!(err, Error::PositionOutOfRange(p, n) if p == pos && n == published),
                            "ack of unpublished position {pos} returned {err:?}",
                        );
                        assert_eq!(
                            reader.ack_floor(),
                            ack_floor,
                            "rejected ack moved the ack floor",
                        );
                        assert!(
                            !reader.is_acked(pos),
                            "rejected ack marked position {pos} acked",
                        );
                    }
                }
                queue
            }

            QueueOperation::AckUpToOffset { offset } => {
                let size = queue.size();
                let up_to = (*offset as u64) % (size + 1);
                let published = state.published();
                if up_to <= published {
                    // Same as ack: in-memory, published, no legal failure.
                    reader
                        .ack_up_to(up_to)
                        .expect("ack_up_to of published position failed");
                    assert!(
                        reader.ack_floor() >= up_to,
                        "ack_up_to({up_to}) left the ack floor at {}",
                        reader.ack_floor(),
                    );
                    state.update_ack_floor(reader.ack_floor());
                } else {
                    // Appended items stay out of range until a commit or sync publishes them.
                    let ack_floor = reader.ack_floor();
                    let err = reader
                        .ack_up_to(up_to)
                        .expect_err("ack_up_to past the published items succeeded");
                    assert!(
                        matches!(err, Error::PositionOutOfRange(p, n) if p == up_to && n == published),
                        "ack_up_to({up_to}) past the published items returned {err:?}",
                    );
                    assert_eq!(
                        reader.ack_floor(),
                        ack_floor,
                        "rejected ack_up_to moved the ack floor",
                    );
                }
                queue
            }

            QueueOperation::Sync => {
                match queue.sync().await {
                    Ok(queue) => {
                        // sync = commit + prune, so success means ALL
                        // previously uncommitted items are now durable too.
                        state.commit_succeeded();
                        state.update_ack_floor(reader.ack_floor());

                        // The prune's deletion parks, so the synced boundary moves only once a
                        // release completes it.
                        state.sync_succeeded(reader.ack_floor(), queue.size(), items_per_section);
                        queue
                    }
                    Err(_) => {
                        // A failed Sync's earlier deletions may or may not have run, so the
                        // recovered floor may land anywhere between the last synced boundary and
                        // the blob-aligned ack floor. `sync_succeeded` is
                        // deliberately not called: `synced_boundary` stays at the last completed
                        // Sync, which remains a valid floor because removals only move the
                        // boundary forward.
                        state.commit_failed();
                        state.mark_mutable_error();
                        break;
                    }
                }
            }

            QueueOperation::ReleaseRemovals => {
                // Parked deletions run oldest first under remove faults, so one can stop after
                // removing only some sections, and the ones behind it remove nothing. A failure
                // is fatal to the queue and leaves the floor anywhere up to the released
                // boundary, so the run ends here.
                *faults.write() = release_faults.clone();
                ctx.removes.release(&ctx.inner).await;
                *faults.write() = op_faults.clone();
                if queue.wait_for_removals().await.is_err() {
                    state.mark_mutable_error();
                    break;
                }
                state.removals_completed();
                queue
            }

            QueueOperation::Reset => {
                reader.reset();
                queue
            }
        };
    }

    state
}

/// Dequeue every unacked item from the recovered reader, checking each recovered position holds
/// tracked content and that exactly `size - ack_floor` items are delivered.
async fn verify_recovered_items(
    reader: &mut Reader<deterministic::Context, Vec<u8>>,
    state: &RecoveryState,
    size: u64,
    ack_floor: u64,
) {
    reader.reset();
    let mut dequeued_count = 0u64;
    loop {
        match reader.try_recv().await {
            Ok(Some((pos, item))) => {
                dequeued_count += 1;

                // Every surviving position was appended by exactly one tracked
                // operation, so it must be tracked and its content must match.
                let value = state
                    .expected_item(pos)
                    .unwrap_or_else(|| panic!("recovered untracked position {pos}"));
                assert_eq!(
                    item,
                    make_item(value),
                    "item at position {pos} has wrong content after recovery",
                );
                assert!(
                    dequeued_count <= size,
                    "dequeued more items than queue size"
                );
            }
            Ok(None) => break,
            Err(err) => panic!(
                "dequeue at position {} failed after recovery: {err} (size={size}, \
                 ack_floor={ack_floor})",
                ack_floor + dequeued_count,
            ),
        }
    }
    assert_eq!(
        dequeued_count,
        size - ack_floor,
        "dequeued {dequeued_count} items but expected {} unacked (size={size}, \
         ack_floor={ack_floor})",
        size - ack_floor,
    );
}

/// Enqueue a new item on the recovered queue, checking it lands at the recovered size and that
/// its commit publishes it to the drained reader.
async fn verify_enqueue(
    queue: Queue<deterministic::Context, Vec<u8>>,
    reader: &mut Reader<deterministic::Context, Vec<u8>>,
    size: u64,
) -> Queue<deterministic::Context, Vec<u8>> {
    let (queue, new_pos) = queue
        .enqueue(&make_item(0xFF))
        .await
        .expect("recovered queue rejected a new enqueue");
    assert_eq!(
        new_pos, size,
        "new item landed away from the recovered queue size"
    );
    let delivered = reader
        .try_recv()
        .await
        .expect("read of the new item failed");
    assert_eq!(
        delivered,
        Some((size, make_item(0xFF))),
        "reader did not deliver the newly enqueued item",
    );
    queue
}

/// Verify the durable prefix and basic usability after a mutable operation failed.
async fn verify_recovery_after_mutable_error(
    queue: Queue<deterministic::Context, Vec<u8>>,
    mut reader: Reader<deterministic::Context, Vec<u8>>,
    state: &RecoveryState,
) {
    let size_before = queue.size();
    let ack_floor = reader.ack_floor();
    let durable_end = state
        .committed
        .last_key_value()
        .map_or(0, |(&position, _)| position + 1);
    assert!(
        size_before >= durable_end,
        "recovered size {size_before} lost committed positions through {durable_end}",
    );

    // A failed operation can leave at most its own tracked items behind, and the
    // faulted recovery pass only truncates, so recovery cannot fabricate items.
    assert!(
        size_before <= state.max_recovered_size(),
        "recovered size {size_before} exceeds all tracked appends ({})",
        state.max_recovered_size(),
    );
    assert!(
        ack_floor <= state.current_ack_floor,
        "recovered ack floor {ack_floor} exceeds requested floor {}",
        state.current_ack_floor,
    );

    // Completed deletions remove blobs durably, so the boundary cannot regress even
    // when a later operation failed. A failed or parked deletion can only advance
    // the floor further, at most to the blob-aligned ack floor, which the requested
    // floor ceiling above already admits.
    assert!(
        ack_floor >= state.synced_boundary,
        "recovered ack floor {ack_floor} regressed below the last synced boundary {}",
        state.synced_boundary,
    );
    verify_recovered_items(&mut reader, state, size_before, ack_floor).await;

    // Usability phase: the recovered instance must accept new writes.
    let queue = verify_enqueue(queue, &mut reader, size_before).await;

    // The persist path must also remain usable.
    let queue = queue.sync().await.expect("recovered queue failed to sync");

    // Destroy exercises the removal path on a post-crash image.
    queue.destroy().await.expect("destroy");
}

/// Verify the queue state after recovery.
async fn verify_recovery(
    queue: Queue<deterministic::Context, Vec<u8>>,
    mut reader: Reader<deterministic::Context, Vec<u8>>,
    state: &RecoveryState,
) {
    if state.saw_mutable_error() {
        verify_recovery_after_mutable_error(queue, reader, state).await;
        return;
    }

    let size = queue.size();
    let ack_floor = reader.ack_floor();

    // The recovered size is bounded below by committed items and above by every tracked append.
    assert!(
        size >= state.min_recovered_size(),
        "recovered size {} is less than minimum expected {}",
        size,
        state.min_recovered_size()
    );
    assert!(
        size <= state.max_recovered_size(),
        "recovered size {} is greater than maximum expected {}",
        size,
        state.max_recovered_size()
    );

    // Recovery reports ack_floor = journal.bounds().start, the start of the oldest
    // retained section. With every operation successful, the only deletions are from
    // Syncs and the crash drops the parked ones, so the recovered floor must equal the
    // section start the last completed deletion established.
    assert_eq!(
        ack_floor, state.synced_boundary,
        "recovered ack_floor must equal the section start the last completed deletion left"
    );

    verify_recovered_items(&mut reader, state, size, ack_floor).await;

    // Usability phase: the recovered instance must accept new writes.
    let queue = verify_enqueue(queue, &mut reader, size).await;

    // Destroy exercises the removal path on a post-crash image.
    queue.destroy().await.expect("destroy");
}

fn fuzz(input: FuzzInput) {
    let page_size = NonZeroU16::new(input.page_size).unwrap();
    let page_cache_size = NonZeroUsize::new(input.page_cache_size).unwrap();
    let items_per_section = NonZeroU64::new(input.items_per_section).unwrap();
    let write_buffer = NonZeroUsize::new(input.write_buffer).unwrap();
    let replay_buffer = NonZeroUsize::new(input.replay_buffer).unwrap();
    let cfg = deterministic::Config::default().with_rng(input.entropy);
    let partition_name = "queue-crash-recovery".to_string();
    let operations = input.operations.clone();
    let sync_failure_rate = input.sync_failure_rate;
    let write_config = input.write_config;
    let remove_rate = Probability::new(u64::from(input.remove_failure) % 101, 100).unwrap();

    let runner = deterministic::Runner::new(cfg);

    let (state, checkpoint) = runner.start_and_recover(|ctx| {
        let partition_name = partition_name.clone();
        let operations = operations.clone();
        async move {
            let queue_cfg = Config {
                partition: partition_name,
                items_per_section,
                compression: None,
                codec_config: ((0usize..).into(), ()),
                page_cache: CacheRef::new(page_size, page_cache_size),
                write_buffer,
                replay_buffer,
            };

            let ctx = DeferredRemoveContext::new(ctx).0;
            let (queue, reader) = Queue::<_, Vec<u8>>::init(ctx.child("storage"), queue_cfg)
                .await
                .expect("init on a fresh partition with no faults armed");

            // Enable fault injection
            let op_faults = deterministic::FaultConfig {
                sync_rate: Some(sync_failure_rate),
                write_rate: Some(write_config),
                ..Default::default()
            };
            let release_faults = deterministic::FaultConfig {
                remove_rate: Some(remove_rate),
                ..op_faults.clone()
            };
            *ctx.inner.storage_fault_config().write() = op_faults.clone();

            run_operations(
                queue,
                reader,
                &operations,
                items_per_section.get(),
                &ctx,
                &op_faults,
                &release_faults,
            )
            .await
        }
    });

    let recovery_partition = partition_name.clone();
    let checkpoint = faulted_recovery(checkpoint, move |ctx| {
        let recovery_partition = recovery_partition.clone();
        async move {
            let queue_cfg = Config {
                partition: recovery_partition,
                items_per_section,
                compression: None,
                codec_config: ((0usize..).into(), ()),
                page_cache: CacheRef::new(page_size, page_cache_size),
                write_buffer,
                replay_buffer,
            };
            Queue::<_, Vec<u8>>::init(ctx.child("faulted_recovery"), queue_cfg).await
        }
    });

    // Recovery phase: re-initialize the queue from the crash checkpoint.
    let runner = deterministic::Runner::from(checkpoint);
    runner.start(|ctx| async move {
        // Disable fault injection for recovery verification
        *ctx.storage_fault_config().write() = deterministic::FaultConfig::default();

        let queue_cfg = Config {
            partition: partition_name,
            items_per_section,
            compression: None,
            codec_config: ((0usize..).into(), ()),
            page_cache: CacheRef::new(page_size, page_cache_size),
            write_buffer,
            replay_buffer,
        };

        let (queue, reader) = Queue::<_, Vec<u8>>::init(ctx.child("storage"), queue_cfg)
            .await
            .expect("clean recovery must succeed on a post-crash image");

        verify_recovery(queue, reader, &state).await;
    });
}

#[cfg(not(test))]
fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

#[cfg(test)]
mod tests {
    use super::*;
    use arbitrary::Unstructured;

    /// The first Sync's deletion runs and the second's is still parked at the crash, so recovery
    /// keeps the section the second released.
    #[test]
    fn fuzz_driver_parked_deletion() {
        let bytes = [0u8; 4_096];
        let mut input = FuzzInput::arbitrary(&mut Unstructured::new(&bytes)).unwrap();
        let never = Probability::new(0, 100).unwrap();
        input.items_per_section = 2;
        input.sync_failure_rate = never;
        input.write_config = deterministic::WriteConfig {
            failure_rate: never,
            retention_rate: never,
            mode: deterministic::PartialWriteMode::Prefix,
        };
        input.remove_failure = 0;
        input.operations = (1..=5)
            .map(|value| QueueOperation::Enqueue { value })
            .chain([
                QueueOperation::DequeueAndAck,
                QueueOperation::DequeueAndAck,
                QueueOperation::Sync,
                QueueOperation::ReleaseRemovals,
                QueueOperation::DequeueAndAck,
                QueueOperation::DequeueAndAck,
                QueueOperation::Sync,
            ])
            .collect();
        fuzz(input);
    }
}
