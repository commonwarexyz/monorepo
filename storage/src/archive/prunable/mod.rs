//! A prunable key-value store for ordered data.
//!
//! Data is stored across two backends, [crate::journal::segmented::fixed] for fixed-size index
//! entries and [crate::journal::segmented::glob::Glob] for values (managed by
//! [crate::journal::segmented::oversized]). The location of written data is stored in-memory by
//! both index and key (see [Indexing](#indexing)) to enable efficient lookups (on average).
//!
//! _Notably, [Archive] does not make use of compaction nor on-disk indexes (and thus has no read
//! nor write amplification during normal operation).
//!
//! # Format
//!
//! [Archive] uses a two-journal structure for efficient page cache usage:
//!
//! **Index Journal (segmented/fixed)** - Fixed-size entries for fast startup replay:
//! ```text
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |10 |11 |12 |13 |14 |15 |16 |17 |18 |19 |20 |21 |22 |23 |
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! |          Index(u64)           |Key(Fixed Size)|        val_offset(u64)        | val_size(u32) |
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! ```
//!
//! **Value Blob** - Raw values with CRC32 checksums (direct reads, no page cache):
//! ```text
//! +---+---+---+---+---+---+---+---+---+---+---+---+
//! |     Compressed Data (variable)    |   CRC32   |
//! +---+---+---+---+---+---+---+---+---+---+---+---+
//! ```
//!
//! # Uniqueness
//!
//! Indices are unique for [Archive] and writing to an occupied index is a no-op. Duplicate
//! indices can be stored via [`crate::archive::MultiArchive::put_multi`].
//!
//! Keys may be stored at multiple indices with either put variant. A lookup by
//! [`crate::archive::Identifier::Key`] may return any live value at that key. If the key
//! appears on both sides of the prune boundary, only entries at or above it are candidates.
//!
//! ## Indexing
//!
//! Each section starts at `index / items_per_section * items_per_section`. It stores a translated
//! key for each journal position and the first journal position for each live index. Positions are
//! grouped by offset from the section start in chunks of `64`. Writing the first position in a
//! chunk allocates the whole chunk.
//!
//! ```text
//! offset:   0 ........ 63   64 ....... 127   128 ...... 191   192 ...... 255
//! chunk:   [ 512 bytes   ] [ 512 bytes    ]   (none stored)  [ 512 bytes    ]
//! ```
//!
//! A full chunk amortizes its `512` bytes over `64` records. Sparse indices can each need a
//! chunk. Each section also keeps a writable tail, which can duplicate a parked chunk. A
//! published view copies the tail and shares parked chunks until they change. A read keeps
//! its section's chunks and blobs alive across a prune.
//!
//! Lookups by key go through a [commonware_utils::handles::Table] from the hash of a translated
//! key to a handle naming the record's section and position. The table stores no keys, so a lookup
//! resolves each candidate handle to the translated key its section holds and reads the index
//! journal only for records whose translated key matches.
//!
//! ## Conflicts
//!
//! Because a translated representation of a key is only ever stored in memory, it is possible (and
//! expected) that two keys will eventually be represented by the same translated key. To handle
//! this case, [Archive] must check the persisted form of all conflicting keys to ensure data from
//! the correct key is returned. Each live record whose translated key matches is a candidate. Its
//! stored key is compared before a value is read. Records that share a translated key, whether
//! through conflicts or one key stored at many indices, occupy one run of the key table, so
//! storing, pruning, and looking up such records each cost time linear in their number, and storing
//! or pruning `k` copies of one key costs `O(k^2)` in total.
//!
//! _If the [Translator] provided by the caller does not uniformly distribute keys across the key
//! space or uses a translated representation that means keys on average have many conflicts,
//! performance will degrade._
//!
//! ## Memory Overhead
//!
//! Each section stores one translated key per journal record and one `8`-byte position per
//! offset of every chunk it holds (see [Indexing](#indexing)). A partial prune clears
//! positions and keeps the translated keys allocated.
//!
//! The key table holds one handle per live record and costs `12` bytes per allocated slot.
//! With dense, unpruned, unique indices and `8`-byte translated keys, the amortized cost is about
//! `32` to `48` bytes per record when the table is three eighths to three quarters full.
//! This estimate assumes full chunks and excludes section, view and allocation overhead.
//! The table never shrinks, so occupancy can fall below that range after pruning.
//!
//! ### MultiArchive Overhead
//!
//! Additional positions for indices written via [crate::archive::MultiArchive::put_multi] are
//! tracked in `extra_indices: BTreeMap<u64, Vec<u64>>`, so the overhead above is unchanged for
//! the first item at an index. For indices with duplicates, the additional in-memory payload is:
//! - one `Vec<u64>` header (`24` bytes), and
//! - `n * 8` bytes for `n` additional positions.
//!
//! Equivalently, this is `24 + (n * 8)` bytes per duplicated index, excluding `BTreeMap` node
//! overhead for `extra_indices`.
//!
//! # Pruning
//!
//! Pruning hides records below the boundary from index, key and range queries. Puts below it
//! do nothing. The boundary only moves forward until restart. Only whole sections are deleted.
//!
//! ```text
//! Visible indices                Section A   Section B
//! After sync                     [0 1 2 3]   [4 5 6 7]
//! start_prune(6)                 [. . . .]   [. . 6 7]
//!   +-- restart with A's index   [0 1 2 3]   [4 5 6 7]
//!   `-- restart without it       [. . . .]   [4 5 6 7]
//! ```
//!
//! [Archive::prune] waits for deletion. [Archive::start_prune] returns a handle so writes can
//! continue. [Archive::wait_for_removals] waits for all deletions without pruning further.
//!
//! [Archive::retained_start] returns the start of section B. Pruning to it after a restart hides
//! section A again and leaves all of B visible.
//!
//! Ongoing writes can defer the recovery marker for the partly pruned section (B). Pruning
//! clears markers before deletion. Recovery checks values past each marker, or from the start
//! of any unmarked section whose index survives.
//!
//! ## Index Cleanup
//!
//! A partial prune clears each hidden index's positions and removes all its key handles.
//! The cache drops whole index pages before the first live record. The translated keys stay
//! in journal order so live handles still point to the same slots. The section tracks
//! disjoint runs of retired positions after the first live record.
//!
//! Dropping a whole section removes its remaining handles and frees its in-memory state.
//! Both paths use the translated keys to find handles without reading the journal or scanning
//! the table. Removal shifts following entries back, so pruning leaves no tombstones and
//! never forces a table rebuild.
//!
//! # Read Path
//!
//! All reads (by index or key) first read the index entry from the index journal to get the
//! value location (offset and size), then read the value from the value blob. The index journal
//! uses a page cache for caching, so hot entries are served from memory. Values are read from disk
//! without the page cache, asking the OS not to cache them. The archive's [ValueCache] serves the
//! values it holds from memory.
//!
//! # Reading While Writing
//!
//! Use [Archive::reader] to read by index while the owner writes. The [Reader] sees flushed entries
//! as soon as the archive publishes them. Reads of the same cold index page can share one fetch.
//! Readers and prepared reads share the archive's value cache.
//!
//! [Archive::prepare_read_by_key] and [Archive::prepare_read_by_index] select a record without
//! starting I/O. The returned future can read it even if the owner prunes it before the first poll.
//!
//! # Compression
//!
//! [Archive] supports optional zstd compression through [Config::compression]. Keep the choice
//! between `None` and `Some(_)` fixed while stored values are retained. Only the compression level
//! may change between initializations when compression is enabled.
//!
//! # Querying for Gaps
//!
//! [Archive] tracks gaps in the index space to enable the caller to efficiently fetch unknown keys
//! using `next_gap`. This is a very common pattern when syncing blocks in a blockchain.
//!
//! # Example
//!
//! ```rust
//! use commonware_runtime::{Spawner, Runner, deterministic, buffer::paged::CacheRef};
//! use commonware_cryptography::{Hasher as _, Sha256};
//! use commonware_storage::{
//!     translator::FourCap,
//!     archive::{
//!         Archive as _,
//!         prunable::{Archive, Config},
//!     },
//!     journal::segmented::value_cache::ValueCache,
//! };
//! use commonware_utils::{NZUsize, NZU16, NZU64};
//!
//! let executor = deterministic::Runner::default();
//! executor.start(|context| async move {
//!     // Create an archive
//!     let cfg = Config {
//!         translator: FourCap,
//!         metadata_partition: "demo-metadata".into(),
//!         key_partition: "demo-index".into(),
//!         key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
//!         value_partition: "demo-value".into(),
//!         compression: Some(3),
//!         codec_config: (),
//!         value_cache: Some(ValueCache::new(NZUsize!(1024))),
//!         items_per_section: NZU64!(1024),
//!         key_write_buffer: NZUsize!(1024 * 1024),
//!         value_write_buffer: NZUsize!(1024 * 1024),
//!         replay_buffer: NZUsize!(4096),
//!     };
//!     let mut archive = Archive::init(context, cfg).await.unwrap();
//!
//!     // Put a key
//!     archive = archive.put(1, Sha256::hash(&[b"data"]), &10).await.unwrap();
//!
//!     // Sync the archive
//!     archive.sync().await.unwrap();
//! });
//! ```

use crate::{journal::segmented::value_cache::ValueCache, translator::Translator};
use commonware_runtime::buffer::paged::CacheRef;
use std::num::{NonZeroU64, NonZeroUsize};

mod storage;
pub use storage::{Archive, Reader};

/// Configuration for [Archive] storage.
pub struct Config<T: Translator, C, V> {
    /// Logic to transform keys into their index representation.
    ///
    /// [Archive] assumes that all internal keys are spread uniformly across the key space.
    /// If that is not the case, lookups may be O(n) instead of O(1).
    pub translator: T,

    /// The partition to use for per-section validation markers. Recovery adopts entries
    /// below a section's marker without re-validating their values.
    pub metadata_partition: String,

    /// The partition to use for the key journal (stores index+key metadata).
    pub key_partition: String,

    /// The page cache to use for the key journal.
    pub key_page_cache: CacheRef,

    /// The partition to use for the value blob (stores values).
    pub value_partition: String,

    /// The compression level to use for the value blob.
    pub compression: Option<u8>,

    /// The [commonware_codec::Codec] configuration to use for the value stored in the archive.
    pub codec_config: C,

    /// The cache the archive keeps the values it stores and reads in, or `None` to read every value
    /// from storage. Either way, the archive asks the OS not to keep values in its page cache.
    /// Archives of one value type can share a cache.
    pub value_cache: Option<ValueCache<V>>,

    /// The number of indices per section. Only complete sections are deleted.
    ///
    /// Keep this value fixed for the life of the archive. [Archive::init] returns
    /// [crate::archive::Error::RecordCorrupted] if a stored index maps to a different section.
    /// Sparse indices can cost `512` bytes per occupied chunk of `64` offsets. See
    /// [Indexing](self#indexing).
    pub items_per_section: NonZeroU64,

    /// The amount of bytes that can be buffered for the key journal before being written to a
    /// [commonware_runtime::Blob].
    pub key_write_buffer: NonZeroUsize,

    /// The amount of bytes that can be buffered for the value journal before being written to a
    /// [commonware_runtime::Blob].
    pub value_write_buffer: NonZeroUsize,

    /// The buffer size to use when replaying a [commonware_runtime::Blob].
    pub replay_buffer: NonZeroUsize,
}

// Written by hand because deriving it would require `V: Clone`.
impl<T: Translator, C: Clone, V> Clone for Config<T, C, V> {
    fn clone(&self) -> Self {
        Self {
            translator: self.translator.clone(),
            metadata_partition: self.metadata_partition.clone(),
            key_partition: self.key_partition.clone(),
            key_page_cache: self.key_page_cache.clone(),
            value_partition: self.value_partition.clone(),
            compression: self.compression,
            codec_config: self.codec_config.clone(),
            value_cache: self.value_cache.clone(),
            items_per_section: self.items_per_section,
            key_write_buffer: self.key_write_buffer,
            value_write_buffer: self.value_write_buffer,
            replay_buffer: self.replay_buffer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        archive::{Archive as _, Error, Identifier, Lookup, MultiArchive as _},
        journal::{Error as JournalError, segmented::glob::corrupt_frame},
        metadata::{self, Metadata},
        translator::{EightCap, FourCap, TwoCap},
    };
    use commonware_codec::{CodecShared, Error as CodecError, FixedSize};
    use commonware_cryptography_crc::Crc32;
    use commonware_macros::{test_group, test_traced};
    use commonware_runtime::{
        Blob as _, Error as RError, Handle, Metrics as _, ReadOptions, Runner, Spawner as _,
        Storage as _, Supervisor as _, WriteOptions, deterministic,
        mocks::{
            DeferredRemoveContext, DeferredRemoves, DelayedOpenContext, DelayedReadContext,
            DelayedSyncContext, Gates, MutationFaultContext, MutationFaults, PendingSyncs,
            RecordingContext, SyncFaultContext, drive_pending_syncs, fail_pending_syncs,
            next_pending_sync, release_next_pending_syncs, release_pending_syncs,
            with_last_budget_unit,
        },
        reschedule,
        telemetry::metrics::{has_metric_value, metric_samples},
    };
    use commonware_utils::{
        Array, NZU16, NZU64, NZUsize,
        channel::oneshot,
        probability,
        sequence::{FixedBytes, U64},
    };
    use futures::poll;
    use rand::RngExt as _;
    use rstest::rstest;
    use std::{
        collections::BTreeMap,
        num::{NonZeroU16, NonZeroU64},
        pin::pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    pub(super) fn test_key(key: &str) -> FixedBytes<64> {
        let mut buf = [0u8; 64];
        let key = key.as_bytes();
        assert!(key.len() <= buf.len());
        buf[..key.len()].copy_from_slice(key);
        FixedBytes::new(buf)
    }

    const DEFAULT_ITEMS_PER_SECTION: u64 = 65536;
    const DEFAULT_WRITE_BUFFER: usize = 1024;
    const DEFAULT_REPLAY_BUFFER: usize = 4096;
    const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);

    const VALUE_CACHE_SIZE: NonZeroUsize = NZUsize!(1024);

    pub(super) fn test_config<T: Translator, V: Clone>(
        partition_prefix: &str,
        items_per_section: NonZeroU64,
        translator: T,
    ) -> Config<T, (), V> {
        Config {
            value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
            translator,
            metadata_partition: format!("{partition_prefix}-metadata"),
            key_partition: format!("{partition_prefix}-index"),
            key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            value_partition: format!("{partition_prefix}-value"),
            codec_config: (),
            compression: None,
            key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
            value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
            replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            items_per_section,
        }
    }

    /// Physical size of one uncompressed i32 value frame in the value journal, per the
    /// glob's frame layout (encoded value followed by its CRC32).
    const I32_VALUE_FRAME_SIZE: u64 =
        (i32::SIZE + crate::journal::segmented::glob::CHECKSUM_SIZE) as u64;

    #[test_traced]
    fn test_put_after_start_sync_is_accepted_before_handle_completes() {
        let executor = deterministic::Runner::default();
        let (_, checkpoint) = executor.start_and_recover(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(DEFAULT_ITEMS_PER_SECTION), FourCap);
            let archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (mut archive, handle) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            let pending_after_start = pending.lock().len();
            assert!(
                pending_after_start > 0,
                "put_start_sync should return while the sync handle is still pending"
            );

            archive = archive
                .put(2, test_key("bbb"), &20)
                .await
                .expect("archive should remain usable before sync completion");
            assert_eq!(
                pending.lock().len(),
                pending_after_start,
                "put should not issue a new storage sync while accepting later data"
            );
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(10));

            release_pending_syncs(&pending);
            handle.await.expect("sync handle should complete");

            let (_archive, follow_up) = archive
                .start_sync()
                .await
                .expect("Failed to start next sync");
            assert!(
                !pending.lock().is_empty(),
                "the later put must remain pending for a future sync"
            );
            release_pending_syncs(&pending);
            follow_up.await.expect("follow-up sync should complete");
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let cfg = test_config("test", NZU64!(DEFAULT_ITEMS_PER_SECTION), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .expect("Failed to reopen archive");

            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), Some(20));
        });
    }

    #[test_traced]
    fn test_duplicate_put_start_sync_observes_in_flight_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(DEFAULT_ITEMS_PER_SECTION), FourCap);
            let archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            assert_eq!(pending.lock().len(), 2);

            let (archive, second) = archive
                .put_start_sync(1, test_key("duplicate"), &99)
                .await
                .expect("Failed to start duplicate sync");
            assert_eq!(
                pending.lock().len(),
                2,
                "duplicate put_start_sync must not issue a new storage sync"
            );

            let started = Arc::new(AtomicUsize::new(0));
            let completed = Arc::new(AtomicUsize::new(0));
            let started_clone = started.clone();
            let completed_clone = completed.clone();
            let waiter = context.inner.child("duplicate").spawn(|_| async move {
                started_clone.fetch_add(1, Ordering::Relaxed);
                second.await.expect("duplicate sync handle should complete");
                completed_clone.fetch_add(1, Ordering::Relaxed);
            });

            while started.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            commonware_runtime::reschedule().await;
            assert_eq!(
                completed.load(Ordering::Relaxed),
                0,
                "duplicate put_start_sync must observe the original in-flight sync"
            );

            release_pending_syncs(&pending);
            first.await.expect("first sync handle should complete");
            while completed.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            waiter.await.expect("duplicate waiter failed");

            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(10));
        });
    }

    #[test_traced]
    fn test_below_floor_put_start_sync_covers_prior_pending_write() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            // Raise the prune floor above index 0, then buffer an unsynced write to retained
            // section 2.
            let archive = archive.prune(1).await.expect("Failed to set prune floor");
            let archive = archive
                .put(2, test_key("pending"), &20)
                .await
                .expect("Failed to buffer retained write");

            // The below-floor put stores nothing, yet the returned handle must cover every
            // previously accepted write. The two parked operations are section 2's index and
            // value syncs.
            assert!(pending.lock().is_empty());
            let (archive, handle) = archive
                .put_start_sync(0, test_key("pruned"), &0)
                .await
                .expect("Failed to request sync through below-floor put");
            assert_eq!(
                pending.lock().len(),
                2,
                "the sync combinator must cover writes accepted before its below-floor put"
            );

            // Releasing the parked syncs completes the handle, proving the covered write
            // durable while the below-floor index stays absent.
            release_pending_syncs(&pending);
            handle.await.expect("covering sync should complete");
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), Some(20));
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn test_below_floor_put_multi_sync_covers_prior_pending_write() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            // Raise the prune floor above index 0, then buffer an unsynced write to retained
            // section 2.
            let archive = archive.prune(1).await.expect("Failed to set prune floor");
            let archive = archive
                .put_multi(2, test_key("pending"), &20)
                .await
                .expect("Failed to buffer retained write");

            // Run the blocking combinator in a spawned task so the test can observe whether it
            // returns while the covering sync is still parked.
            pending.arm();
            let completed = Arc::new(AtomicUsize::new(0));
            let completed_clone = completed.clone();
            let task = context.inner.child("put_multi_sync").spawn(|_| async move {
                let result = archive.put_multi_sync(0, test_key("pruned"), &0).await;
                completed_clone.store(1, Ordering::Relaxed);
                result
            });
            while pending.calls() == 0 && completed.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }

            // The below-floor put stores nothing, yet the blocking call must not return before
            // the previously buffered write is durable.
            assert_eq!(
                completed.load(Ordering::Relaxed),
                0,
                "put_multi_sync must wait for writes accepted before its below-floor put"
            );
            assert!(pending.calls() > 0);
            let archive = drive_pending_syncs(&pending, task)
                .await
                .expect("put_multi_sync task failed")
                .expect("put_multi_sync failed");

            // The covered write survives while the below-floor index stays absent.
            assert_eq!(archive.get_all(2).await.unwrap(), Some(vec![20]));
            assert_eq!(archive.get_all(0).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn test_overlapping_put_start_sync_waits_for_in_flight_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(DEFAULT_ITEMS_PER_SECTION), FourCap);
            let archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            let pending_after_first = pending.lock().len();
            assert!(pending_after_first > 0);

            let started = Arc::new(AtomicUsize::new(0));
            let completed = Arc::new(AtomicUsize::new(0));
            let started_clone = started.clone();
            let completed_clone = completed.clone();
            let waiter = context.inner.child("second").spawn(|_| async move {
                started_clone.fetch_add(1, Ordering::Relaxed);
                let (archive, second) = archive
                    .put_start_sync(2, test_key("bbb"), &20)
                    .await
                    .expect("Failed to start second sync");
                completed_clone.fetch_add(1, Ordering::Relaxed);
                (archive, second)
            });

            while started.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            commonware_runtime::reschedule().await;
            assert_eq!(completed.load(Ordering::Relaxed), 0);
            assert_eq!(
                pending.lock().len(),
                pending_after_first,
                "second put_start_sync must not start new syncs before the first completes"
            );

            release_pending_syncs(&pending);
            first.await.expect("first sync handle should complete");
            while completed.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            let (archive, second) = waiter.await.expect("second put task failed");
            assert!(!pending.lock().is_empty());
            release_pending_syncs(&pending);
            second.await.expect("second sync handle should complete");

            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), Some(20));
        });
    }

    #[test_traced]
    fn test_sync_after_put_start_sync_waits_for_in_flight_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(DEFAULT_ITEMS_PER_SECTION), FourCap);
            let archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            assert!(!pending.lock().is_empty());

            let started = Arc::new(AtomicUsize::new(0));
            let completed = Arc::new(AtomicUsize::new(0));
            let started_clone = started.clone();
            let completed_clone = completed.clone();
            let waiter = context.inner.child("sync").spawn(|_| async move {
                started_clone.fetch_add(1, Ordering::Relaxed);
                let archive = archive.sync().await.expect("sync should complete");
                completed_clone.fetch_add(1, Ordering::Relaxed);
                archive
            });

            while started.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            commonware_runtime::reschedule().await;
            assert_eq!(
                completed.load(Ordering::Relaxed),
                0,
                "shutdown sync must wait for the in-flight put_start_sync handle"
            );

            release_pending_syncs(&pending);
            first.await.expect("first sync handle should complete");
            while completed.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            let archive = waiter.await.expect("sync task failed");
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(10));
        });
    }

    #[test_traced]
    fn test_destroy_after_put_start_sync_waits_for_in_flight_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(DEFAULT_ITEMS_PER_SECTION), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            assert!(!pending.lock().is_empty());

            let started = Arc::new(AtomicUsize::new(0));
            let completed = Arc::new(AtomicUsize::new(0));
            let started_clone = started.clone();
            let completed_clone = completed.clone();
            let waiter = context.inner.child("destroy").spawn(|_| async move {
                started_clone.fetch_add(1, Ordering::Relaxed);
                archive.destroy().await.expect("destroy should complete");
                completed_clone.fetch_add(1, Ordering::Relaxed);
            });

            while started.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            commonware_runtime::reschedule().await;
            assert_eq!(
                completed.load(Ordering::Relaxed),
                0,
                "destroy must wait for the in-flight put_start_sync handle"
            );

            release_pending_syncs(&pending);
            first.await.expect("first sync handle should complete");
            while completed.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            waiter.await.expect("destroy task failed");
        });
    }

    #[test_traced]
    fn test_prune_after_put_start_sync_waits_for_in_flight_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            assert!(!pending.lock().is_empty());

            let started = Arc::new(AtomicUsize::new(0));
            let completed = Arc::new(AtomicUsize::new(0));
            let started_clone = started.clone();
            let completed_clone = completed.clone();
            let waiter = context.inner.child("prune").spawn(|_| async move {
                started_clone.fetch_add(1, Ordering::Relaxed);
                let archive = archive.prune(2).await.expect("prune should complete");
                completed_clone.fetch_add(1, Ordering::Relaxed);
                archive
            });

            while started.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            commonware_runtime::reschedule().await;
            assert_eq!(
                completed.load(Ordering::Relaxed),
                0,
                "prune must wait for in-flight syncs on pruned sections"
            );

            release_pending_syncs(&pending);
            first
                .await
                .expect("sync handle should complete despite pruning");
            while completed.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            let archive = waiter.await.expect("prune task failed");
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn test_prune_surfaces_failed_in_flight_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            fail_pending_syncs(&pending);

            let err = archive
                .prune(2)
                .await
                .expect_err("prune must surface a failed in-flight sync");
            assert!(matches!(
                err,
                Error::Journal(JournalError::Runtime(RError::Io(_)))
            ));

            let err = first.await.expect_err("first sync handle should fail");
            assert!(matches!(err, RError::Io(_)));
        });
    }

    #[test_traced]
    fn test_put_start_sync_after_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            release_pending_syncs(&pending);
            first.await.expect("first sync handle should complete");

            let archive = archive.prune(2).await.expect("Failed to prune");

            // Both syncs must succeed without requesting the pruned section again.
            let (archive, second) = archive
                .put_start_sync(2, test_key("bbb"), &20)
                .await
                .expect("put_start_sync after prune should succeed");
            release_pending_syncs(&pending);
            second.await.expect("second sync handle should complete");
            let archive = drive_pending_syncs(&pending, archive.sync())
                .await
                .expect("sync after prune should succeed");

            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), None);
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), Some(20));
        });
    }

    #[test_traced]
    fn test_overlapping_put_start_sync_restarts_after_all_handles_complete() {
        let executor = deterministic::Runner::default();
        let (_, checkpoint) = executor.start_and_recover(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start first sync");
            assert_eq!(pending.lock().len(), 2);

            let (_archive, second) = archive
                .put_start_sync(2, test_key("bbb"), &20)
                .await
                .expect("Failed to start second sync");
            assert_eq!(
                pending.lock().len(),
                4,
                "different sections should be able to have independent in-flight syncs"
            );

            release_pending_syncs(&pending);
            first.await.expect("first sync handle should complete");
            second.await.expect("second sync handle should complete");
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .expect("Failed to reopen archive");

            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), Some(20));
        });
    }

    #[test_traced]
    fn test_overlapping_put_start_sync_restarts_only_completed_handles() {
        let executor = deterministic::Runner::default();
        let (_, checkpoint) = executor.start_and_recover(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start first sync");
            let (archive, second) = archive
                .put_start_sync(2, test_key("bbb"), &20)
                .await
                .expect("Failed to start second sync");
            assert_eq!(pending.lock().len(), 4);

            release_next_pending_syncs(&pending, 2);
            first.await.expect("first sync handle should complete");

            drop(second);
            drop(archive);
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let cfg = test_config("test", NZU64!(1), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .expect("Failed to reopen archive");

            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn test_failed_start_sync_is_returned_by_next_start_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("test", NZU64!(DEFAULT_ITEMS_PER_SECTION), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            let (archive, first) = archive
                .put_start_sync(1, test_key("aaa"), &10)
                .await
                .expect("Failed to start sync");
            assert_eq!(pending.lock().len(), 2);
            fail_pending_syncs(&pending);

            let archive = archive
                .put(2, test_key("bbb"), &20)
                .await
                .expect("write should be accepted before observing the failed sync");

            // The next start_sync returns the failed batch before it starts a flush.
            let Err(err) = archive.start_sync().await else {
                panic!("next start_sync should return the failed in-flight sync");
            };
            assert!(matches!(
                err,
                Error::Journal(JournalError::Runtime(RError::Io(_)))
            ));

            let err = first.await.expect_err("first sync handle should fail");
            assert!(matches!(err, RError::Io(_)));
        });
    }

    #[test_traced]
    fn test_archive_truncates_at_first_invalid_value() {
        deterministic::Runner::default().start(|context| async move {
            for (name, bad_position, retained) in [("first", 0, 0), ("middle", 1, 1)] {
                let cfg = test_config(&format!("invalid-{name}"), NZU64!(4), FourCap);

                // Seed three values in one section. The sync leaves them durable with no marker
                // (the active section's boundary stays debt), so reopen must CRC-validate every
                // frame from position 0.
                let mut archive = Archive::init(context.child(name), cfg.clone())
                    .await
                    .unwrap();
                for (index, value) in [10, 20, 30].into_iter().enumerate() {
                    archive = archive
                        .put(index as u64, test_key(&format!("key-{index}")), &value)
                        .await
                        .unwrap();
                }
                archive = archive.sync().await.unwrap();
                drop(archive);

                corrupt_frame(
                    &context,
                    &cfg.value_partition,
                    &0u64.to_be_bytes(),
                    bad_position,
                    I32_VALUE_FRAME_SIZE,
                )
                .await;

                // Every frame after the first invalid one belongs to the same uncommitted suffix,
                // even if its own CRC is valid:
                //
                // first:  [bad]              [valid] [valid] -> []
                // middle: [valid, retained]  [bad]   [valid] -> [valid]
                let archive =
                    Archive::<_, _, FixedBytes<64>, i32>::init(context.child(name), cfg.clone())
                        .await
                        .unwrap();
                assert_eq!(
                    archive.ranges().collect::<Vec<_>>(),
                    if retained == 0 {
                        Vec::new()
                    } else {
                        vec![(0, retained - 1)]
                    }
                );
                for (index, value) in [10, 20, 30].into_iter().enumerate() {
                    let expected = (index < retained as usize).then_some(value);
                    assert_eq!(
                        archive.get(Identifier::Index(index as u64)).await.unwrap(),
                        expected
                    );
                }
                drop(archive);

                // The truncation was made durable before the first reopen returned: a second
                // reopen observes the same retained prefix.
                let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child(name), cfg)
                    .await
                    .unwrap();
                assert_eq!(archive.last_index(), retained.checked_sub(1));
                archive.destroy().await.unwrap();
            }
        });
    }

    #[test_traced]
    fn test_archive_completes_interrupted_rewind_to_empty_section() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_config("empty-rewind", NZU64!(4), FourCap);

            // Seed one durable value, then drop the sidecar so startup cannot consult markers
            // and must reconcile the journals alone.
            let archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            let archive = archive.put(0, test_key("zero"), &10).await.unwrap();
            let archive = archive.sync().await.unwrap();
            drop(archive);
            context.remove(&cfg.metadata_partition, None).await.unwrap();

            // Model a crash between Archive's two durable section truncations:
            //
            //     before: index [A] -> values [A]
            //     crash:  index [ ]    values [A]
            //
            // Archive owns both journals, so startup must finish removing the unindexed value.
            let (index, _) = context
                .open(&cfg.key_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            index.resize(0).await.unwrap();
            index.sync().await.unwrap();
            drop(index);
            let (_, value_size) = context
                .open(&cfg.value_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            assert_eq!(value_size, I32_VALUE_FRAME_SIZE);

            let archive =
                Archive::<_, _, FixedBytes<64>, i32>::init(context.child("repair"), cfg.clone())
                    .await
                    .unwrap();
            assert_eq!(archive.last_index(), None);
            drop(archive);
            let (_, value_size) = context
                .open(&cfg.value_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            assert_eq!(value_size, 0, "startup must finish the value truncation");
            context.remove(&cfg.metadata_partition, None).await.unwrap();

            // Once both halves of the rewind are empty, missing derived metadata does not require
            // durability work:
            //
            //     index [ ]    values [ ]    metadata [ ] -> no rewind, no sync
            //
            // This keeps the recovery write bounded to the restart that actually finds the
            // orphaned value bytes.
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("clean_restart"),
                pending: pending.clone(),
            };
            pending.arm();
            let completed = Arc::new(AtomicUsize::new(0));
            let completed_clone = completed.clone();
            let cfg_clone = cfg.clone();
            let task = context.child("clean_restart_task").spawn(|_| async move {
                let result = Archive::init(delayed.child("archive"), cfg_clone).await;
                completed_clone.store(1, Ordering::Relaxed);
                result
            });
            while pending.calls() == 0 && completed.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            if pending.calls() != 0 {
                pending.unblock();
                let _ = task.await;
                panic!("clean empty-section restart must not issue durability operations");
            }
            pending.unblock();
            let archive = task.await.unwrap().unwrap();

            // The repaired empty section accepts a fresh write at the reclaimed offsets, and
            // the write survives reopen.
            let archive = archive.put(0, test_key("new"), &20).await.unwrap();
            let archive = archive.sync().await.unwrap();
            drop(archive);
            let (_, value_size) = context
                .open(&cfg.value_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            assert_eq!(value_size, I32_VALUE_FRAME_SIZE);

            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(20));
            archive.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_validation_marker_skips_previously_validated_values() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_config("marker-skip", NZU64!(4), FourCap);

            // Seed two durable values with no published marker.
            let mut archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            archive = archive.put(0, test_key("zero"), &10).await.unwrap();
            archive = archive.put(1, test_key("one"), &20).await.unwrap();
            archive = archive.sync().await.unwrap();
            drop(archive);

            // Simulate an archive created before validation markers existed. The first open
            // scans every retained value and writes the additive sidecar:
            //
            // first open:  [value 0] [value 1] -> validate 2
            // second open: [marker covers both] -> validate 0
            context.remove(&cfg.metadata_partition, None).await.unwrap();
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(
                context.child("first_open"),
                cfg.clone(),
            )
            .await
            .unwrap();
            assert_eq!(archive.ranges().collect::<Vec<_>>(), vec![(0, 1)]);
            drop(archive);

            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(
                context.child("second_open"),
                cfg.clone(),
            )
            .await
            .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(20));

            // Append a third value above the marker. Its boundary stays debt, so the third open
            // must validate the suffix and adopt the covered pair into one contiguous range.
            let archive = archive.put(2, test_key("two"), &30).await.unwrap();
            let archive = archive.sync().await.unwrap();
            drop(archive);

            let archive =
                Archive::<_, _, FixedBytes<64>, i32>::init(context.child("third_open"), cfg)
                    .await
                    .unwrap();
            assert_eq!(archive.ranges().collect::<Vec<_>>(), vec![(0, 2)]);
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(20));
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), Some(30));
        });
    }

    #[test_traced]
    fn test_validation_marker_skips_covered_interior_values() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_config("marker-covered-interior", NZU64!(4), FourCap);

            // Publish a boundary covering both values. The terminal value remains the floor's
            // cross-journal proof. The earlier value must not be revisited during startup.
            let archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            let archive = archive.put(0, test_key("zero"), &10).await.unwrap();
            let archive = archive.put(1, test_key("one"), &20).await.unwrap();

            // The first sync proves the data durable. The second publishes the resulting marker.
            let archive = archive.sync().await.unwrap();
            let archive = archive.sync().await.unwrap();
            drop(archive);

            // Damage only the covered interior frame. Initialization succeeds because the marker
            // skips it, while a direct read still exposes its invalid checksum.
            corrupt_frame(
                &context,
                &cfg.value_partition,
                &0u64.to_be_bytes(),
                0,
                I32_VALUE_FRAME_SIZE,
            )
            .await;
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert!(archive.get(Identifier::Index(0)).await.is_err());
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(20));
        });
    }

    #[test_traced]
    fn test_validation_marker_damage_never_mutates() {
        #[derive(Clone, Copy)]
        enum Damage {
            MissingIndex,
            MissingValues,
            TruncatedIndex,
            TruncatedValues,
            CorruptIndex,
            CorruptValues,
        }

        deterministic::Runner::default().start(|context| async move {
            // Every shape damages data at or below a published marker. Marked bytes were proven
            // durable before publication, so startup must treat their loss as corruption (or
            // leave it to lazy reads) without mutating either journal.
            for (name, damage) in [
                ("missing_index", Damage::MissingIndex),
                ("missing_values", Damage::MissingValues),
                ("truncated_index", Damage::TruncatedIndex),
                ("truncated_values", Damage::TruncatedValues),
                ("corrupt_index", Damage::CorruptIndex),
                ("corrupt_values", Damage::CorruptValues),
            ] {
                let case = context.child(name);
                let cfg = test_config(name, NZU64!(4), FourCap);

                // Seed one marked item: the blocking put proves it durable and the trailing
                // sync publishes its marker.
                let archive = Archive::init(case.child("seed"), cfg.clone())
                    .await
                    .unwrap();
                let archive = archive.put_sync(0, test_key("zero"), &10).await.unwrap();
                let archive = archive.sync().await.unwrap();
                drop(archive);

                // The marker proves that both journals contained one durable validated item:
                //
                // metadata: section 0 -> 1
                // index:    section 0 -> [record]
                // values:   section 0 -> [frame]
                //
                // Prune removes the marker durably before either journal, so missing or truncated
                // marked data is corruption, not an interrupted prune.
                let (_, index_size) = context
                    .open(&cfg.key_partition, &0u64.to_be_bytes())
                    .await
                    .unwrap();
                let (_, value_size) = context
                    .open(&cfg.value_partition, &0u64.to_be_bytes())
                    .await
                    .unwrap();
                let damage_index = matches!(
                    damage,
                    Damage::MissingIndex | Damage::TruncatedIndex | Damage::CorruptIndex
                );
                let damaged_partition = if damage_index {
                    &cfg.key_partition
                } else {
                    &cfg.value_partition
                };
                let damaged_size = match damage {
                    Damage::MissingIndex | Damage::MissingValues => {
                        context
                            .remove(damaged_partition, Some(&0u64.to_be_bytes()))
                            .await
                            .unwrap();
                        None
                    }
                    Damage::TruncatedIndex | Damage::TruncatedValues => {
                        let (blob, size) = context
                            .open(damaged_partition, &0u64.to_be_bytes())
                            .await
                            .unwrap();
                        let size = if damage_index { size - 1 } else { 0 };
                        blob.resize(size).await.unwrap();
                        blob.sync().await.unwrap();
                        Some(size)
                    }
                    Damage::CorruptIndex | Damage::CorruptValues => {
                        let (blob, size) = context
                            .open(damaged_partition, &0u64.to_be_bytes())
                            .await
                            .unwrap();
                        let byte = blob
                            .read_at(0, 1, ReadOptions::default())
                            .await
                            .unwrap()
                            .coalesce();
                        let byte = byte.as_ref()[0];
                        blob.write_at(0, vec![byte ^ 0xFF], WriteOptions::SYNC)
                            .await
                            .unwrap();
                        Some(size)
                    }
                };

                // Marked values are never re-read at startup: value damage that preserves the
                // floor's byte range surfaces lazily at get, like covered interior values.
                if matches!(damage, Damage::CorruptValues) {
                    for child in ["first", "second"] {
                        let archive = Archive::<_, _, FixedBytes<64>, i32>::init(
                            case.child(child),
                            cfg.clone(),
                        )
                        .await
                        .expect("marked value damage must not fail startup");
                        assert!(archive.get(Identifier::Index(0)).await.is_err());
                        drop(archive);
                        let (_, size) = context
                            .open(&cfg.value_partition, &0u64.to_be_bytes())
                            .await
                            .unwrap();
                        assert_eq!(size, value_size, "adoption must preserve the damaged frame");
                    }
                    continue;
                }

                // Failed startups must be byte-stable across repeated opens: rejection happens
                // before any repair could mutate the marked section.
                for child in ["first", "second"] {
                    let result =
                        Archive::<_, _, FixedBytes<64>, i32>::init(case.child(child), cfg.clone())
                            .await;
                    assert!(
                        matches!(result, Err(Error::Journal(JournalError::Corruption(_)))),
                        "damaged marked section must remain visible as corruption"
                    );

                    let (surviving_partition, surviving_size) = if damage_index {
                        (&cfg.value_partition, value_size)
                    } else {
                        (&cfg.key_partition, index_size)
                    };
                    let (_, size) = context
                        .open(surviving_partition, &0u64.to_be_bytes())
                        .await
                        .unwrap();
                    assert_eq!(
                        size, surviving_size,
                        "failed startup must preserve the surviving journal section"
                    );
                    if let Some(damaged_size) = damaged_size {
                        let (_, size) = context
                            .open(damaged_partition, &0u64.to_be_bytes())
                            .await
                            .unwrap();
                        assert_eq!(
                            size, damaged_size,
                            "failed startup must not normalize the damaged journal section"
                        );
                    }
                }
            }
        });
    }

    #[test_traced]
    fn test_validation_floor_rejection_precedes_index_suffix_repair() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_config("floor-order", NZU64!(4), FourCap);

            // Seed one marked item: the blocking put proves it durable and the trailing sync
            // publishes its marker.
            let archive =
                Archive::<_, _, FixedBytes<64>, i32>::init(context.child("seed"), cfg.clone())
                    .await
                    .unwrap();
            let archive = archive.put_sync(0, test_key("zero"), &10).await.unwrap();
            let archive = archive.sync().await.unwrap();
            drop(archive);

            // Append trailing junk past the index tail. Alone, this is repairable damage that
            // suffix repair would truncate on the next open.
            let (index, index_size) = context
                .open(&cfg.key_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            index
                .write_at(index_size, vec![0xA5; 7], WriteOptions::SYNC)
                .await
                .unwrap();
            let expected_size = index_size + 7;

            // Break the floor's terminal index page so preflight rejects the section before
            // the repairable trailing junk can be truncated.
            let byte = index
                .read_at(0, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            index
                .write_at(0, vec![byte.as_ref()[0] ^ 0xFF], WriteOptions::SYNC)
                .await
                .unwrap();
            let expected = index
                .read_at(0, expected_size as usize, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            drop(index);

            // Repeated failed opens must leave the section byte-identical, junk included: the
            // floor check rejects the section before suffix repair can truncate anything.
            for child in ["first", "second"] {
                let result =
                    Archive::<_, _, FixedBytes<64>, i32>::init(context.child(child), cfg.clone())
                        .await;
                assert!(matches!(
                    result,
                    Err(Error::Journal(JournalError::Corruption(_)))
                ));

                let (index, actual_size) = context
                    .open(&cfg.key_partition, &0u64.to_be_bytes())
                    .await
                    .unwrap();
                assert_eq!(actual_size, expected_size);
                let actual = index
                    .read_at(0, actual_size as usize, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce();
                assert_eq!(actual.as_ref(), expected.as_ref());
            }
        });
    }

    #[test_traced]
    fn test_validation_marker_survives_torn_index_tail_rewrite() {
        let executor = deterministic::Runner::default();
        let (_, checkpoint) = executor.start_and_recover(|context| async move {
            let cfg = test_config("marker-torn-tail", NZU64!(4), FourCap);
            let archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();

            // Publish a marker for one record while its index occupies only part of the first page.
            let archive = archive.put_sync(0, test_key("zero"), &10).await.unwrap();
            let archive = archive.sync().await.unwrap();

            // A physical page is the logical page plus a two-slot trailer, where each slot is a
            // two-byte length and a four-byte checksum over that length's prefix of the page:
            //
            //   [ records ... pad ......][len0 crc0][len1 crc1]
            //   0               page_size         +6        +12
            //
            // The first write filled slot 0 for one record and left slot 1 zeroed.
            let page_size = usize::from(PAGE_SIZE.get());
            let physical_page_size = page_size + 12;
            let record_size = u64::SIZE + FixedBytes::<64>::SIZE + u64::SIZE + u32::SIZE;
            assert!(record_size < page_size);
            let old_page = context
                .logical_blob(&cfg.key_partition, &0u64.to_be_bytes())
                .unwrap();
            assert_eq!(old_page.len(), physical_page_size);
            let old_len =
                u16::from_be_bytes(old_page[page_size..page_size + 2].try_into().unwrap()) as usize;
            let old_crc =
                u32::from_be_bytes(old_page[page_size + 2..page_size + 6].try_into().unwrap());
            assert_eq!(old_len, record_size);
            assert_eq!(old_crc, Crc32::checksum(&old_page[..old_len]));

            // Capture Archive's same-page extension, then persist only the prefix through the new
            // slot's length. This is the exact Prefix fault cut: the old slot remains valid while
            // the new slot's checksum retains its prior zero bytes.
            let archive = archive.put_sync(1, test_key("one"), &20).await.unwrap();
            drop(archive);
            let (index, size) = context
                .open(&cfg.key_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            assert_eq!(size, physical_page_size as u64);
            let new_page = index
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let new_page = new_page.as_ref().to_vec();
            assert_eq!(
                &new_page[page_size..page_size + 6],
                &old_page[page_size..page_size + 6],
            );
            let new_len =
                u16::from_be_bytes(new_page[page_size + 6..page_size + 8].try_into().unwrap())
                    as usize;
            let new_crc =
                u32::from_be_bytes(new_page[page_size + 8..page_size + 12].try_into().unwrap());
            assert_eq!(new_len, 2 * record_size);
            assert_eq!(new_crc, Crc32::checksum(&new_page[..new_len]));

            // Restore the one-record image, then replay the extended image only through slot
            // 1's length. The stored page now holds both records' data, a valid slot 0 covering
            // one record, and a slot 1 that advertises two records with a stale zero checksum:
            //
            //   [ record 0 | record 1 | pad ][len0 crc0][len1 crc1]
            //     persisted prefix ends after len1 --------------^
            index
                .write_at(0, old_page.clone(), WriteOptions::SYNC)
                .await
                .unwrap();
            let torn_prefix = page_size + 6 + 2;
            index
                .write_at(0, new_page[..torn_prefix].to_vec(), WriteOptions::SYNC)
                .await
                .unwrap();
            let torn_page = index
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let torn_page = torn_page.as_ref();
            assert_eq!(
                &torn_page[page_size..page_size + 6],
                &old_page[page_size..page_size + 6],
            );
            assert_eq!(
                u16::from_be_bytes(torn_page[page_size + 6..page_size + 8].try_into().unwrap(),)
                    as usize,
                new_len,
            );
            let torn_crc =
                u32::from_be_bytes(torn_page[page_size + 8..page_size + 12].try_into().unwrap());
            assert_ne!(torn_crc, Crc32::checksum(&torn_page[..new_len]));
            drop(index);

            // Both value frames survive the torn index write, leaving recovery to decide which
            // bytes are orphaned.
            let (_, value_size) = context
                .open(&cfg.value_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            assert_eq!(value_size, 2 * I32_VALUE_FRAME_SIZE);
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            pending.arm();
            let cfg = test_config("marker-torn-tail", NZU64!(4), FourCap);

            // Recovery must trust the marker-covered record, select the older checksum slot,
            // durably zero the torn one, and durably remove only the orphaned value suffix.
            let archive = drive_pending_syncs(
                &pending,
                Archive::<_, _, FixedBytes<64>, i32>::init(delayed.child("reopen"), cfg.clone()),
            )
            .await
            .unwrap();
            assert_eq!(pending.calls(), 2);
            assert_eq!(archive.last_index(), Some(0));
            assert_eq!(archive.ranges().collect::<Vec<_>>(), vec![(0, 0)]);
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), None);
            drop(archive);

            let (_, value_size) = context
                .open(&cfg.value_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            assert_eq!(value_size, I32_VALUE_FRAME_SIZE);
        });
    }

    #[test_traced]
    fn test_startup_publishes_validated_marker_without_data_resync() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_config("startup-order", NZU64!(4), FourCap);

            // Seed one durable value with no published marker, so the next startup must
            // validate it and derive the marker itself.
            let archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            let archive = archive.put(0, test_key("zero"), &10).await.unwrap();
            let archive = archive.sync().await.unwrap();
            drop(archive);

            // Reopen through the armed wrapper to count every durability operation startup
            // issues.
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            pending.arm();
            let completed = Arc::new(AtomicUsize::new(0));
            let completed_clone = completed.clone();
            let reopen_cfg = cfg.clone();
            let task = context.child("startup").spawn(|_| async move {
                let result =
                    Archive::<_, _, FixedBytes<64>, i32>::init(delayed.child("reopen"), reopen_cfg)
                        .await;
                completed_clone.store(1, Ordering::Relaxed);
                result
            });

            while pending.calls() == 0 && completed.load(Ordering::Relaxed) == 0 {
                commonware_runtime::reschedule().await;
            }
            commonware_runtime::reschedule().await;

            // Startup-readable bytes are already durable. A clean reopen should start only the
            // derived marker and return while that metadata sync drives itself in the background.
            let calls = pending.calls();
            let finished = completed.load(Ordering::Relaxed);
            if calls != 1 || finished != 1 {
                pending.unblock();
                let _ = task.await;
                panic!(
                    "clean startup must return after starting one marker sync, calls={calls}, \
                     finished={finished}"
                );
            }

            pending.unblock();
            let archive = task.await.unwrap().unwrap().sync().await.unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(10));
            drop(archive);

            // The published marker must leave a reopenable archive.
            Archive::<_, _, FixedBytes<64>, i32>::init(context.child("marker_reopen"), cfg)
                .await
                .unwrap()
                .destroy()
                .await
                .unwrap();
        });
    }

    #[test_traced]
    fn test_startup_marker_failure_fails_next_sync() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_config("startup-marker-failure", NZU64!(4), FourCap);

            // Seed one durable value with no published marker, so reopen must derive one.
            let archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            let archive = archive.put(0, test_key("zero"), &10).await.unwrap();
            let archive = archive.sync().await.unwrap();
            drop(archive);

            // Reopen with the armed wrapper. The only durability operation startup issues is
            // the derived marker sync, left parked.
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            pending.arm();
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(delayed.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(pending.lock().len(), 1);

            // A marker sync failure must not vanish: the next sync call observes the completed
            // generation and surfaces the failure as a metadata error.
            fail_pending_syncs(&pending);
            assert!(matches!(archive.sync().await, Err(Error::Metadata(_))));
        });
    }

    /// Submit one section and leave both data writes under the test's control.
    async fn pending_section(
        context: deterministic::Context,
    ) -> (
        Archive<FourCap, DelayedSyncContext<deterministic::Context>, U64, i32>,
        PendingSyncs,
        Handle<()>,
    ) {
        let pending = PendingSyncs::default();
        let delayed = DelayedSyncContext {
            inner: context,
            pending: pending.clone(),
        };
        let archive = Archive::init(
            delayed.child("archive"),
            test_config("yield", NZU64!(1), FourCap),
        )
        .await
        .unwrap();
        let (archive, first) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
        (archive, pending, first)
    }

    #[test]
    fn checking_an_interrupted_flush_preserves_its_other_write() {
        deterministic::Runner::default().start(|context| async move {
            // An empty submission sees one worker stop while its sibling is pending.
            let (archive, pending, original) = pending_section(context).await;
            drop(next_pending_sync(&pending).release);
            let (archive, skipped) = archive.start_sync().await.unwrap();
            drop(skipped);

            // Both the first caller and the archive still cover the failed write.
            next_pending_sync(&pending)
                .release
                .send(Err(RError::WriteFailed))
                .unwrap();
            assert!(matches!(original.await, Err(RError::WriteFailed)));
            assert!(matches!(
                archive.sync().await,
                Err(Error::Journal(JournalError::Runtime(RError::WriteFailed)))
            ));
        });
    }

    #[test]
    fn overlapping_flush_waits_only_for_writers_it_reuses() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Both sections share one request. Keep section zero's writers parked.
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let mut archive = Archive::init(
                delayed.child("archive"),
                test_config("overlap", NZU64!(2), FourCap),
            )
            .await
            .unwrap();
            for i in [0, 2] {
                archive = archive.put(i, U64::new(i), &10).await.unwrap();
            }
            let (archive, first) = archive.start_sync().await.unwrap();
            drop(first);
            let index = next_pending_sync(&pending);
            release_next_pending_syncs(&pending, 1);
            let value = next_pending_sync(&pending);
            release_next_pending_syncs(&pending, 1);

            // Section one can flush again, but its receipt still covers section zero.
            let (archive, mut covering) =
                archive.put_start_sync(3, U64::new(3), &30).await.unwrap();
            release_pending_syncs(&pending);
            assert!(archive.reader().has(3));
            assert!(futures::poll!(&mut covering).is_pending());
            index.release.send(Ok(())).unwrap();
            value.release.send(Ok(())).unwrap();
            covering.await.unwrap();
        });
    }

    /// A stopped batch prevents a new section from being flushed or published.
    #[test]
    fn stopped_batch_prevents_submission_after_cooperative_yield() {
        deterministic::Runner::default().start(|context| async move {
            // Lose the observer and stop the first batch before submitting the second.
            let (archive, pending, first) = pending_section(context).await;
            drop(first);
            let archive = archive.put(1, U64::new(1), &20).await.unwrap();
            for op in pending.lock().drain(..) {
                op.release.send(Err(RError::Closed)).unwrap();
            }
            let starts = pending.starts();

            // Spend the last budget unit before the archive checks earlier writes.
            let (archive, receipt) = with_last_budget_unit(async {
                Handle::ready(Ok(())).await.unwrap();
                archive.start_sync().await.unwrap()
            });
            assert_eq!(pending.starts(), starts);
            assert!(!archive.reader().has(1));
            assert!(matches!(receipt.await, Err(RError::Closed)));
        });
    }

    /// A completed marker failure remains visible at submission and on a detached receipt,
    /// even if another completion has spent the task's cooperative budget.
    #[rstest::rstest]
    // A failed marker takes precedence over a stopped batch at entry.
    #[case::submission(false)]
    // A detached receipt checks the marker after its data completes.
    #[case::receipt(true)]
    fn completed_marker_survives_cooperative_yield(#[case] detached: bool) {
        deterministic::Runner::default().start(|context| async move {
            // Leave the marker for a durable section in flight.
            let (archive, pending, first) = pending_section(context).await;
            release_pending_syncs(&pending);
            first.await.unwrap();
            let (archive, receipt) = archive.start_sync().await.unwrap();
            let marker = pending.lock().pop().unwrap();

            // A detached receipt can be polled after the marker has failed.
            if detached {
                marker.release.send(Err(RError::WriteFailed)).unwrap();
                let result = with_last_budget_unit(async {
                    Handle::ready(Ok(())).await.unwrap();
                    receipt.await
                });
                assert!(matches!(result, Err(RError::WriteFailed)));
                return;
            }

            // Spend the last unit before the archive checks either completion.
            drop(receipt);
            let (archive, data) = archive.put_start_sync(1, U64::new(1), &20).await.unwrap();
            drop(data);
            marker.release.send(Err(RError::WriteFailed)).unwrap();
            for op in pending.lock().drain(..) {
                op.release.send(Err(RError::Closed)).unwrap();
            }
            let result = with_last_budget_unit(async {
                Handle::ready(Ok(())).await.unwrap();
                archive.sync().await
            });
            assert!(matches!(
                result,
                Err(Error::Metadata(metadata::Error::Runtime(
                    RError::WriteFailed
                )))
            ));
        });
    }

    /// The next sync observes a failed marker even if a later data batch also failed.
    #[rstest::rstest]
    #[case::start(false)]
    #[case::blocking(true)]
    #[test_traced]
    fn dropped_marker_failure_survives_data_error(
        #[case] blocking: bool,
        #[values(RError::Closed, RError::Aborted, RError::WriteFailed)] data_error: RError,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let archive = Archive::init(
                delayed.child("archive"),
                test_config("marker-then-data-error", NZU64!(1), FourCap),
            )
            .await
            .unwrap();

            // Leave the recovery marker for section 0 in flight.
            let (archive, first) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
            release_pending_syncs(&pending);
            first.await.unwrap();
            let (archive, marker) = archive.start_sync().await.unwrap();
            marker.await.unwrap();
            assert_eq!(pending.lock().len(), 1);
            let marker = pending.lock().remove(0);

            // Lose the observer of the second batch before either error is visible.
            let (archive, second) = archive.put_start_sync(1, U64::new(1), &20).await.unwrap();
            drop(second);
            marker.release.send(Err(RError::WriteFailed)).unwrap();
            for op in pending.lock().drain(..) {
                op.release.send(Err(data_error.clone())).unwrap();
            }

            // The next observer must see the write failure without starting another sync.
            let starts = pending.starts();
            let result = if blocking {
                archive.sync().await.map(|_| ())
            } else {
                archive.start_sync().await.map(|_| ())
            };
            assert!(
                matches!(
                    result,
                    Err(Error::Metadata(metadata::Error::Runtime(
                        RError::WriteFailed
                    )))
                ),
                "sync must report the marker failure: {result:?}"
            );
            assert_eq!(pending.starts(), starts);
        });
    }

    #[test_traced]
    fn test_start_sync_submits_each_section_once_and_advances_markers_under_overlap() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let cfg = test_config("overlap", NZU64!(1), FourCap);
            let mut archive = Archive::init(delayed.child("archive"), cfg.clone())
                .await
                .unwrap();
            let mut previous = None;
            for index in 0..16 {
                let older = pending.lock().len();
                let sync;
                (archive, sync) = archive
                    .put_start_sync(index, U64::new(index), &10)
                    .await
                    .unwrap();
                release_next_pending_syncs(&pending, older);
                if let Some(handle) = previous.replace(sync) {
                    handle.await.unwrap();
                }
            }
            let metrics = context.encode();

            // Reopen the marker store with the last section's data sync still held.
            drop(previous);
            drop(archive);
            let markers = Metadata::<_, U64, u64>::init(
                context.child("markers"),
                metadata::Config {
                    partition: cfg.metadata_partition,
                    codec_config: (),
                },
            )
            .await
            .unwrap();
            assert_eq!(markers.get(&U64::new(0)), Some(&1));
            assert_eq!(markers.get(&U64::new(15)), None);

            // Each section was submitted once.
            assert!(has_metric_value(
                &metrics,
                "oversized_index_synced_total",
                16
            ));
            assert!(has_metric_value(
                &metrics,
                "oversized_values_synced_total",
                16
            ));
        });
    }

    #[test_traced]
    fn test_start_sync_observes_dropped_batch_failure_before_submission() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let archive = Archive::init(
                delayed.child("archive"),
                test_config("dropped", NZU64!(1), FourCap),
            )
            .await
            .unwrap();
            let (archive, first) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
            drop(first);
            fail_pending_syncs(&pending);
            let starts = pending.starts();
            assert!(matches!(
                archive.put_start_sync(1, U64::new(1), &20).await,
                Err(Error::Journal(JournalError::Runtime(RError::Io(_))))
            ));

            // The put ran first, but the call started no new sync.
            assert_eq!(pending.starts(), starts);
        });
    }

    /// After a batch stops, a write to the same section stays buffered. The next sync handle
    /// reports the interruption without submitting another batch.
    #[rstest::rstest]
    #[case::closed(RError::Closed)]
    #[case::aborted(RError::Aborted)]
    #[test_traced]
    fn test_start_sync_keeps_ended_batch_outstanding(#[case] ended: RError) {
        deterministic::Runner::default().start(|context| async move {
            let reports =
                |err: &RError| std::mem::discriminant(err) == std::mem::discriminant(&ended);
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let archive = Archive::init(
                delayed.child("archive"),
                test_config("ended", NZU64!(DEFAULT_ITEMS_PER_SECTION), FourCap),
            )
            .await
            .unwrap();

            // The runtime ends the first batch after its handle was dropped.
            let (archive, first) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
            drop(first);
            for op in pending.lock().drain(..) {
                op.release.send(Err(ended.clone())).unwrap();
            }

            // A write to the same section is accepted. Its request starts no sync and reports
            // the ended batch.
            let starts = pending.starts();
            let (archive, second) = archive
                .put_start_sync(1, U64::new(1), &20)
                .await
                .expect("an ended batch must not fail the next start_sync");
            assert_eq!(pending.starts(), starts);

            // Readers see what the first batch flushed and not the unflushed write.
            let reader = archive.reader();
            assert!(reader.has(0));
            assert!(!reader.has(1));

            // A request with nothing new reports it too, and a blocking sync returns it.
            let (archive, third) = archive.start_sync().await.unwrap();
            assert_eq!(pending.starts(), starts);
            assert!(matches!(
                archive.sync().await,
                Err(Error::Journal(JournalError::Runtime(err))) if reports(&err)
            ));
            assert!(second.await.is_err_and(|err| reports(&err)));
            assert!(third.await.is_err_and(|err| reports(&err)));
        });
    }

    /// The previous write ends while the next flush waits for the same section.
    #[rstest::rstest]
    #[case::stopped(RError::Closed)]
    #[case::failed(RError::WriteFailed)]
    #[test_traced]
    fn overlapping_flush_observes_both_writers(#[case] value: RError) {
        deterministic::Runner::default().start(|context| async move {
            // Leave the index and value syncs in flight.
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let archive = Archive::init(
                delayed.child("archive"),
                test_config("overlap", NZU64!(2), FourCap),
            )
            .await
            .unwrap();
            let (archive, first) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
            drop(first);

            // The second put fits in memory. Its flush must wait for both writers.
            let archive = archive.put(1, U64::new(1), &20).await.unwrap();
            let reader = archive.reader();
            let mut next = std::pin::pin!(archive.start_sync());
            assert!(futures::poll!(&mut next).is_pending());
            let index = next_pending_sync(&pending);
            let data = next_pending_sync(&pending);
            index.release.send(Err(RError::Closed)).unwrap();
            data.release.send(Err(value.clone())).unwrap();

            // A stopped flush publishes nothing and reports shutdown through its handle.
            match next.await {
                Ok((_archive, handle)) => {
                    assert!(reader.has(0));
                    assert!(!reader.has(1));
                    assert_eq!(pending.starts(), 2);
                    assert!(matches!(
                        (value, handle.await),
                        (RError::Closed, Err(RError::Closed))
                            | (RError::WriteFailed, Err(RError::WriteFailed))
                    ));
                }
                Err(err) => assert!(
                    matches!(value, RError::WriteFailed)
                        && matches!(
                            err,
                            Error::Journal(JournalError::Runtime(RError::WriteFailed))
                        ),
                    "unexpected submission error: {err:?}"
                ),
            }
        });
    }

    /// An interrupted marker leaves later writes buffered. `start_sync` reports the interruption
    /// through its handle and a blocking sync returns it directly.
    #[rstest::rstest]
    #[case::closed(RError::Closed)]
    #[case::aborted(RError::Aborted)]
    #[test_traced]
    fn test_start_sync_reports_ended_marker_by_handle(#[case] ended: RError) {
        deterministic::Runner::default().start(|context| async move {
            let reports =
                |err: &RError| std::mem::discriminant(err) == std::mem::discriminant(&ended);
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let archive = Archive::init(
                delayed.child("archive"),
                test_config("ended-marker", NZU64!(1), FourCap),
            )
            .await
            .unwrap();

            // Section 0 is durable, so the request for section 1 starts its marker after the
            // index and value syncs.
            let (archive, first) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
            release_pending_syncs(&pending);
            first.await.unwrap();
            let (archive, second) = archive.put_start_sync(1, U64::new(1), &20).await.unwrap();
            assert_eq!(pending.lock().len(), 3);
            drop(second);

            // The runtime ends the marker while section 1's data is in flight.
            let marker = pending.lock().remove(2);
            marker.release.send(Err(ended.clone())).unwrap();

            // A later write stays buffered. The handle still waits for section 1's data
            // before reporting the ended marker.
            let archive = archive.put(2, U64::new(2), &30).await.unwrap();
            let starts = pending.starts();
            let (archive, mut third) = archive
                .start_sync()
                .await
                .expect("an ended marker must not fail the next start_sync");
            assert_eq!(pending.starts(), starts);
            assert!(!archive.reader().has(2));
            assert!(futures::poll!(&mut third).is_pending());
            release_pending_syncs(&pending);
            assert!(matches!(
                archive.sync().await,
                Err(Error::Metadata(metadata::Error::Runtime(err))) if reports(&err)
            ));
            assert_eq!(pending.starts(), starts);
            assert!(third.await.is_err_and(|err| reports(&err)));
        });
    }

    #[rstest::rstest]
    #[case::held(None)]
    #[case::closed(Some(RError::Closed))]
    #[case::aborted(Some(RError::Aborted))]
    #[test_traced]
    fn test_start_sync_reports_later_failure(#[case] first_error: Option<RError>) {
        deterministic::Runner::default().start(|context| async move {
            // Both the second handle and a blocking sync cover the two sections.
            let (archive, pending, _first) = pending_section(context).await;
            let (archive, second) = archive.put_start_sync(1, U64::new(1), &20).await.unwrap();
            let mut sync = std::pin::pin!(archive.sync());
            assert!(futures::poll!(&mut sync).is_pending());

            // The second index fails while the first is still pending or has stopped.
            let failed = pending.lock().remove(2);
            failed.release.send(Err(RError::WriteFailed)).unwrap();
            if let Some(err) = first_error {
                pending.lock().remove(0).release.send(Err(err)).unwrap();
            }

            // Both observers must surface the failure without waiting for the value writes.
            assert!(matches!(second.await, Err(RError::WriteFailed)));
            assert!(matches!(
                sync.await,
                Err(Error::Journal(JournalError::Runtime(RError::WriteFailed)))
            ));
        });
    }

    /// A stopped index must not hide a ready failure in the same flush.
    #[rstest::rstest]
    #[case::value(1, false)]
    #[case::sections(2, false)]
    #[case::many_sections(31, false)]
    #[case::marker(1, true)]
    #[test_traced]
    fn test_stopped_sync_reports_ready_failure(#[case] sections: u64, #[case] marker: bool) {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let mut archive = Archive::init(
                delayed.child("archive"),
                test_config("stopped", NZU64!(1), FourCap),
            )
            .await
            .unwrap();

            // A durable section leaves a marker for the next flush.
            if marker {
                let first;
                (archive, first) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
                release_pending_syncs(&pending);
                first.await.unwrap();
            }

            // Submit every new section together and start observing both sync paths.
            for index in 1..=sections {
                archive = archive.put(index, U64::new(index), &20).await.unwrap();
            }
            let (archive, receipt) = archive.start_sync().await.unwrap();
            let mut sync = std::pin::pin!(archive.sync());
            assert!(futures::poll!(&mut sync).is_pending());

            // Only the last write fails. Every other completion reports shutdown.
            assert_eq!(
                pending.lock().len(),
                2 * sections as usize + usize::from(marker)
            );
            let failed = pending.lock().pop().unwrap();
            for write in pending.lock().drain(..) {
                write.release.send(Err(RError::Closed)).unwrap();
            }
            failed.release.send(Err(RError::WriteFailed)).unwrap();

            // A blocking sync also identifies whether the marker failed.
            assert!(matches!(receipt.await, Err(RError::WriteFailed)));
            let err = sync.await.unwrap_err();
            if marker {
                assert!(matches!(
                    err,
                    Error::Metadata(metadata::Error::Runtime(RError::WriteFailed))
                ));
            } else {
                assert!(matches!(
                    err,
                    Error::Journal(JournalError::Runtime(RError::WriteFailed))
                ));
            }
        });
    }

    #[test_traced]
    fn test_blocking_sync_checks_marker_after_all_covered_data() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let archive = Archive::init(
                delayed.child("archive"),
                test_config("late-marker", NZU64!(1), FourCap),
            )
            .await
            .unwrap();
            let (archive, first) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
            release_pending_syncs(&pending);
            first.await.unwrap();
            let (archive, _held) = archive.put_start_sync(1, U64::new(1), &20).await.unwrap();
            let archive = archive.put(2, U64::new(2), &30).await.unwrap();

            // Drive the sync until it has started section 2's index and value syncs. They park
            // behind section 1's data and section 0's marker.
            let mut sync = std::pin::pin!(archive.sync());
            while pending.lock().len() < 5 {
                assert!(futures::poll!(&mut sync).is_pending());
                reschedule().await;
            }
            let section_2 = pending.lock().drain(3..).collect::<Vec<_>>();
            assert_eq!(section_2.len(), 2);

            // Section 2 becomes durable while section 1's data is held, and the sync keeps
            // waiting.
            let completions = pending.completions();
            for op in section_2 {
                op.release.send(Ok(())).unwrap();
            }
            while pending.completions() < completions + 2 {
                assert!(futures::poll!(&mut sync).is_pending());
                reschedule().await;
            }

            // The marker fails before section 1's data completes.
            let marker = pending.lock().remove(2);
            marker.release.send(Err(RError::WriteFailed)).unwrap();
            release_pending_syncs(&pending);
            assert!(matches!(
                sync.await,
                Err(Error::Metadata(metadata::Error::Runtime(
                    RError::WriteFailed
                )))
            ));
        });
    }

    #[test_traced]
    fn test_start_sync_observes_marker_failure_at_data_completion() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("marker-failure", NZU64!(1), FourCap);
            let archive = Archive::init(delayed.child("archive"), cfg).await.unwrap();
            let (archive, first) = archive
                .put_start_sync(0, test_key("zero"), &10)
                .await
                .unwrap();
            release_pending_syncs(&pending);
            first.await.unwrap();

            let (_archive, mut second) = archive
                .put_start_sync(1, test_key("one"), &20)
                .await
                .unwrap();

            // Start waiting while the marker and both data syncs are still pending.
            assert_eq!(pending.lock().len(), 3);
            assert!(futures::poll!(&mut second).is_pending());

            // The marker starts last but fails before either data sync completes.
            pending
                .lock()
                .remove(2)
                .release
                .send(Err(RError::WriteFailed))
                .unwrap();
            release_pending_syncs(&pending);
            assert!(matches!(second.await, Err(RError::WriteFailed)));
        });
    }

    #[test_traced]
    fn test_start_sync_publishes_closed_section_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_config("marker-lag", NZU64!(4), FourCap);

            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let archive = Archive::init(delayed.child("archive"), cfg.clone())
                .await
                .unwrap();

            // The first call has no prior durability proof, so it starts only the index and value
            // syncs. Moving to section 4 closes section 0 and publishes its completed boundary
            // alongside the new section's data syncs:
            //
            // call 1: section 0 data durable, marker absent
            // call 2: section 4 data pending, section 0 marker pending
            let (archive, first) = archive
                .put_start_sync(0, test_key("zero"), &10)
                .await
                .unwrap();
            assert_eq!(pending.lock().len(), 2);
            release_pending_syncs(&pending);
            first.await.unwrap();

            let archive = archive.put(4, test_key("four"), &40).await.unwrap();
            let (archive, second) = archive.start_sync().await.unwrap();
            assert_eq!(pending.lock().len(), 3);
            release_pending_syncs(&pending);
            second.await.unwrap();
            drop(archive);

            // Reopen adopts section 0 through its published marker and validates section 4
            // above its absent one. Both items must survive.
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(
                context.child("first_reopen"),
                cfg.clone(),
            )
            .await
            .unwrap();
            assert_eq!(archive.ranges().collect::<Vec<_>>(), vec![(0, 0), (4, 4)]);
            drop(archive);

            Archive::<_, _, FixedBytes<64>, i32>::init(context.child("second_reopen"), cfg)
                .await
                .unwrap()
                .destroy()
                .await
                .unwrap();
        });
    }

    #[test_traced]
    fn test_sync_publishes_closed_section_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_config("blocking-marker-lag", NZU64!(4), FourCap);

            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let archive = Archive::init(delayed.child("archive"), cfg.clone())
                .await
                .unwrap();

            // Prove section 0's single item durable so its boundary becomes publishable debt.
            let (archive, first) = archive
                .put_start_sync(0, test_key("zero"), &10)
                .await
                .unwrap();
            assert_eq!(pending.lock().len(), 2);
            release_pending_syncs(&pending);
            first.await.unwrap();

            // Buffer section 4 and park its blocking sync behind the armed gate.
            let archive = archive.put(4, test_key("four"), &40).await.unwrap();
            pending.arm();
            let completed = Arc::new(AtomicUsize::new(0));
            let completed_clone = completed.clone();
            let task = delayed.inner.child("sync").spawn(|_| async move {
                let archive = archive.sync().await.unwrap();
                completed_clone.store(1, Ordering::Relaxed);
                archive
            });

            while pending.calls() < 2 {
                commonware_runtime::reschedule().await;
            }
            commonware_runtime::reschedule().await;

            // The marker for closed section 0 must start alongside section 4's data sync, rather
            // than after it:
            //
            // data:   section 4 [0 -------- 1)  <- current sync, two journals
            // marker: section 0 [0 -------- 1)  <- previous durable boundary
            let parked_syncs = pending.lock().len();
            if parked_syncs != 3 {
                // Let the spawned operation unwind before reporting the regression. Otherwise the
                // deterministic runner would correctly keep waiting for its parked durability work.
                pending.unblock();
                let _ = task.await;
                panic!(
                    "blocking sync must not serialize the derived marker behind data: \
                     parked {parked_syncs} durability operations"
                );
            }

            // The two data journals enqueue first. Release only the metadata operation to prove
            // that publishing the older boundary cannot satisfy the blocking data contract. The
            // marker future is polled only when a later request observes it, so this test
            // cannot wait for it to park before releasing it.
            let metadata = pending.lock().remove(2);
            metadata.release.send(Ok(())).unwrap();
            commonware_runtime::reschedule().await;
            assert_eq!(
                completed.load(Ordering::Relaxed),
                0,
                "publishing the previous marker must not complete the current data sync"
            );

            release_pending_syncs(&pending);
            let archive = task.await.unwrap();
            drop(archive);

            // Both items survive reopen: the published marker adopts section 0 and validation
            // covers section 4.
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(
                delayed.inner.child("first_reopen"),
                cfg.clone(),
            )
            .await
            .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(4)).await.unwrap(), Some(40));
            drop(archive);

            Archive::<_, _, FixedBytes<64>, i32>::init(delayed.inner.child("second_reopen"), cfg)
                .await
                .unwrap()
                .destroy()
                .await
                .unwrap();
        });
    }

    #[test_traced]
    fn test_sync_delays_immediately_ready_durable_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Started durability operations complete immediately and are only counted.
            let pending = PendingSyncs::default();
            pending.unblock();
            let immediate = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("ready-marker-lag", NZU64!(4), FourCap);

            let archive = Archive::init(immediate.child("archive"), cfg)
                .await
                .unwrap();
            let initial_starts = pending.starts();
            let archive = archive.put_sync(0, test_key("zero"), &10).await.unwrap();

            // The unblocked wrapper returns immediately-ready data-sync handles while retaining
            // the number of durability operations. The current boundary must still become
            // publication debt for the next sync, rather than making this call synchronously
            // persist a marker after its data:
            //
            // call 1: two data syncs, marker absent
            // call 2: no new data, one marker sync
            assert_eq!(pending.starts() - initial_starts, 2);

            let archive = archive.sync().await.unwrap();
            assert_eq!(pending.starts() - initial_starts, 3);
            archive.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_sync_batches_markers_by_active_section() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Started durability operations complete immediately and are only counted.
            let pending = PendingSyncs::default();
            pending.unblock();
            let immediate = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("section-marker-batch", NZU64!(4), FourCap);
            let archive = Archive::init(immediate.child("archive"), cfg)
                .await
                .unwrap();
            let initial_starts = pending.starts();

            // Repeated writes in one active section start only the index and value durability
            // operations. Its marker remains debt until writes move to another section.
            let archive = archive.put_sync(0, test_key("zero"), &10).await.unwrap();
            let archive = archive.put_sync(1, test_key("one"), &20).await.unwrap();
            assert_eq!(pending.starts() - initial_starts, 4);

            // Moving to section 4 publishes section 0's completed boundary alongside the two data
            // operations for section 4. An explicit empty sync then flushes the final partial
            // section once. Another empty sync has no durability work.
            let archive = archive.put_sync(4, test_key("four"), &40).await.unwrap();
            assert_eq!(pending.starts() - initial_starts, 7);
            let archive = archive.sync().await.unwrap();
            assert_eq!(pending.starts() - initial_starts, 8);
            let archive = archive.sync().await.unwrap();
            assert_eq!(pending.starts() - initial_starts, 8);
            archive.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_start_sync_withholds_marker_for_unproven_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_config("marker-unproven-boundary", NZU64!(4), FourCap);

            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let archive = Archive::init(delayed.child("archive"), cfg.clone())
                .await
                .unwrap();

            // Prove section 0's single item so it owns publishable marker debt.
            let (archive, first) = archive
                .put_start_sync(0, test_key("zero"), &10)
                .await
                .unwrap();
            release_pending_syncs(&pending);
            first.await.unwrap();

            // Moving to section 4 starts its data syncs and publishes section 0's boundary.
            let archive = archive.put(4, test_key("four"), &40).await.unwrap();
            let (archive, second) = archive.start_sync().await.unwrap();
            assert_eq!(pending.lock().len(), 3);

            // Complete only the marker generation, which parked last. Section 4's data syncs
            // stay in flight, so nothing beyond its published floor is proven. Sync futures
            // are lazy, so the released marker resolves when the next request polls it.
            let marker = pending.lock().pop().expect("marker sync parked");
            marker
                .release
                .send(Ok(()))
                .expect("marker sync receiver dropped");

            // The next request observes the completed marker generation and retires caught-up
            // barriers. It must not manufacture a durability proof for section 4: publishing
            // its unproven length as a marker would let a crash that keeps the marker but
            // loses the in-flight items make every reopen fail. The two operations started
            // here are section 8's index and value syncs.
            let archive = archive.put(8, test_key("eight"), &80).await.unwrap();
            let before = pending.starts();
            let (archive, third) = archive.start_sync().await.unwrap();
            assert_eq!(pending.starts() - before, 2);

            release_pending_syncs(&pending);
            second.await.unwrap();
            third.await.unwrap();

            // Every boundary publishes once proven. A blocking sync flushes the remaining
            // debt and a reopen sees all three sections.
            let archive = drive_pending_syncs(&pending, archive.sync()).await.unwrap();
            drop(archive);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(
                archive.ranges().collect::<Vec<_>>(),
                vec![(0, 0), (4, 4), (8, 8)]
            );
            archive.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_sync_publishes_previous_durable_sections_across_section_changes() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_config("cross-section-marker-lag", NZU64!(1), FourCap);

            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let archive = Archive::init(delayed.child("archive"), cfg.clone())
                .await
                .unwrap();

            // Three items land in three single-item sections, each through its own blocking
            // sync.
            let archive = drive_pending_syncs(&pending, archive.put_sync(0, test_key("zero"), &10))
                .await
                .unwrap();
            let archive = drive_pending_syncs(&pending, archive.put_sync(1, test_key("one"), &20))
                .await
                .unwrap();
            let archive = drive_pending_syncs(&pending, archive.put_sync(2, test_key("two"), &30))
                .await
                .unwrap();
            drop(archive);

            // Every item occupies its own section. Each blocking sync publishes the preceding
            // call's completed section while synchronizing the current section:
            //
            // call 1: data section 0, marker absent
            // call 2: data section 1, marker section 0
            // call 3: data section 2, marker section 1
            //
            // Markers may trail durable data, but changing sections must not strand every earlier
            // proof and turn startup validation into an unbounded full-archive scan.
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(
                context.child("first_reopen"),
                cfg.clone(),
            )
            .await
            .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(20));
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), Some(30));
            drop(archive);

            Archive::<_, _, FixedBytes<64>, i32>::init(context.child("second_reopen"), cfg)
                .await
                .unwrap()
                .destroy()
                .await
                .unwrap();
        });
    }

    #[test_traced]
    fn test_empty_sync_publishes_final_durable_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_config("empty-sync-marker", NZU64!(1), FourCap);

            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let archive = Archive::init(delayed.child("archive"), cfg.clone())
                .await
                .unwrap();

            // Seed one durable item. The two starts are section 0's index and value syncs.
            let archive = drive_pending_syncs(&pending, archive.put_sync(0, test_key("zero"), &10))
                .await
                .unwrap();
            assert_eq!(pending.starts(), 2);

            // A blocking sync with no new data flushes the final lagging marker without
            // re-synchronizing the already durable section:
            //
            // call 1: data section 0, marker absent
            // call 2: data absent,    marker section 0
            let archive = drive_pending_syncs(&pending, archive.sync()).await.unwrap();
            assert_eq!(pending.starts(), 3);

            // Once the marker completes, another empty sync has no durability work.
            let archive = drive_pending_syncs(&pending, archive.sync()).await.unwrap();
            assert_eq!(pending.starts(), 3);
            drop(archive);

            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(10));
        });
    }

    #[test_traced]
    fn test_sync_recreates_settled_section_barrier() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // The archive holds a marker publication back while the previous one is in flight,
            // so the exact sync counts below assume each sync completes in call order.
            context.storage().set_reorder_rate(probability!(0.0));
            let cfg = test_config("marker-recreate", NZU64!(2), FourCap);

            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let archive = Archive::init(delayed.child("archive"), cfg.clone())
                .await
                .unwrap();

            // Each successful call publishes the preceding section and retains the current one as
            // marker debt. Returning to section 0 must start its new barrier at the retained
            // one-item prefix rather than at zero.
            let archive = drive_pending_syncs(&pending, archive.put_sync(0, test_key("zero"), &10))
                .await
                .unwrap();
            assert_eq!(pending.starts(), 2);
            let archive = drive_pending_syncs(&pending, archive.put_sync(2, test_key("two"), &30))
                .await
                .unwrap();
            assert_eq!(pending.starts(), 5);
            let archive = drive_pending_syncs(&pending, archive.put_sync(1, test_key("one"), &20))
                .await
                .unwrap();
            assert_eq!(pending.starts(), 8);

            // Flush the final marker, then prove another empty sync has no retained work.
            let archive = drive_pending_syncs(&pending, archive.sync()).await.unwrap();
            assert_eq!(pending.starts(), 9);
            let archive = drive_pending_syncs(&pending, archive.sync()).await.unwrap();
            assert_eq!(pending.starts(), 9);
            drop(archive);

            // The recreated barrier's final marker covers section 0's full two-item prefix, so
            // a reopen sees every value.
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(10));
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(20));
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), Some(30));
        });
    }

    #[test_traced]
    fn test_prune_clears_validation_marker_before_section_reuse() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_config("marker-reuse", NZU64!(2), FourCap);

            // Seed one marked item in section 0 (the trailing sync publishes its marker), then
            // prune the section away. Prune must remove the durable marker along with the data:
            // a surviving marker would make the next init fail by claiming a marked section
            // with no journals.
            let archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            let archive = archive.put_sync(0, test_key("old"), &10).await.unwrap();
            let archive = archive.sync().await.unwrap();
            let archive = archive.prune(2).await.unwrap();
            drop(archive);

            // Reinitialization resets the in-memory prune floor, so section 0 can be created again
            // if the application does not reapply its durable floor. Make the replacement bytes
            // durable without a second sync call that could publish their new marker:
            //
            // old section 0: [position 0 -> 10] --prune--> absent
            // new section 0: [position 0 -> 20] --sync data only--> validate on reopen
            //
            // A stale marker from the old incarnation would incorrectly skip that validation.
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let archive = Archive::init(delayed.child("reuse"), cfg.clone())
                .await
                .unwrap();
            let archive = archive.put(0, test_key("new"), &20).await.unwrap();
            let (archive, handle) = archive.start_sync().await.unwrap();
            assert_eq!(pending.lock().len(), 2);
            release_pending_syncs(&pending);
            handle.await.unwrap();
            drop(archive);

            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(20));
        });
    }

    type SectionArchive<E> = Archive<EightCap, E, U64, u64>;

    /// With four indices per section, pruning to 1 hides a prefix and pruning to 4 deletes it.
    fn section_config() -> Config<EightCap, (), u64> {
        test_config("sections", NZU64!(4), EightCap)
    }

    /// Park batches outside the fault injector to fail individual removals after submission.
    fn deferred_removals<E>(
        inner: E,
    ) -> (
        DeferredRemoveContext<MutationFaultContext<E>>,
        DeferredRemoves,
        MutationFaults,
    ) {
        let faults = MutationFaults::default();
        let (storage, deletes) = DeferredRemoveContext::new(MutationFaultContext {
            inner,
            faults: faults.clone(),
        });
        (storage, deletes, faults)
    }

    /// A single durable file cannot expose a record or prevent the next append.
    #[rstest]
    #[case::index_first(true)]
    #[case::values_first(false)]
    #[test_traced]
    fn test_opening_either_file_can_finish_first(#[case] index_first: bool) {
        let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(10))
            .start_and_recover(move |context| async move {
                // Both opens must start before either one finishes.
                let pending = Gates::default();
                let gated = DelayedOpenContext {
                    inner: context.child("gated"),
                    pending: pending.clone(),
                };
                let cfg = section_config();
                let archive = SectionArchive::init(gated, cfg.clone()).await.unwrap();
                let value = pending.arm();
                let index = pending.arm();
                let put = context
                    .child("put")
                    .spawn(move |_| async move { archive.put(0, U64::new(0), &10).await });
                value.blocked.await.unwrap();
                index.blocked.await.unwrap();

                // Wait for one file to exist before failing the other open.
                let (ready, held, partition) = if index_first {
                    (index.release, value.release, &cfg.key_partition)
                } else {
                    (value.release, index.release, &cfg.value_partition)
                };
                ready.send(()).unwrap();
                while !context
                    .scan(partition)
                    .await
                    .is_ok_and(|names| names.len() == 1)
                {
                    reschedule().await;
                }
                drop(held);
                assert!(matches!(
                    put.await.unwrap(),
                    Err(Error::Journal(JournalError::Runtime(RError::Closed)))
                ));
            });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            // The failed append left no record. Reuse the same index with a distinct key.
            let archive = SectionArchive::init(context.child("recover"), section_config())
                .await
                .unwrap();
            assert_eq!(archive.first_index(), None);
            drop(archive.put_sync(0, U64::new(1), &11).await.unwrap());

            // Only the replacement survives a second open.
            let archive = SectionArchive::init(context.child("reopen"), section_config())
                .await
                .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(11));
            assert_eq!(
                archive.get(Identifier::Key(&U64::new(0))).await.unwrap(),
                None
            );
        });
    }

    /// The retained start moves only when a prune releases a section. Pruning a reopened archive
    /// to it restores the kept section's hidden prefix and still ignores puts below it.
    #[test_traced]
    fn test_retained_start_restores_kept_sections() {
        deterministic::Runner::default().start(|context| async move {
            let mut archive = SectionArchive::init(context.child("seed"), section_config())
                .await
                .unwrap();
            for index in 0..12 {
                archive = archive.put(index, U64::new(index), &index).await.unwrap();
            }
            archive = archive.sync().await.unwrap();
            assert_eq!(archive.retained_start(), 0);

            // Sections hold four indices. A lower prune does not move the boundary back.
            for (min, expected) in [(3, 0), (4, 4), (6, 4), (5, 4), (10, 8)] {
                archive = archive.prune(min).await.unwrap();
                assert_eq!(archive.retained_start(), expected, "prune({min})");
            }
            assert_eq!(archive.first_index(), Some(10));
            let retained = archive.retained_start();
            drop(archive);

            let archive = SectionArchive::init(context.child("reopen"), section_config())
                .await
                .unwrap();
            assert_eq!(archive.retained_start(), 0);
            let archive = archive.prune(retained).await.unwrap();
            let archive = archive.put(7, U64::new(7), &7).await.unwrap();
            assert_eq!(archive.retained_start(), retained);
            assert_eq!(archive.ranges().collect::<Vec<_>>(), [(8, 11)]);
        });
    }

    /// A partly pruned section with no marker can retire without delaying the next receipt.
    #[rstest]
    #[case::in_order([0, 3])]
    #[case::out_of_order([3, 0])]
    #[test_traced]
    fn test_rolling_prune_needs_no_write_and_does_not_block_the_next_receipt(
        #[case] order: [u64; 2],
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(move |context| async move {
            // Record the writes and deletions that reach storage.
            let (recorded, calls) = RecordingContext::new(context.child("record"));
            let (storage, deletes, faults) = deferred_removals(recorded);
            let cfg = section_config();
            let mut archive = SectionArchive::init(storage.child("archive"), cfg.clone())
                .await
                .unwrap();

            // Hide index 0, even when it follows the live record in journal order.
            for index in order {
                archive = archive
                    .put(index, U64::new(index), &(10 + index))
                    .await
                    .unwrap();
            }
            let archive = archive.sync().await.unwrap();
            let (archive, removal) = archive.start_prune(1).await.unwrap();
            assert!(matches!(removal.peek(), Some(Ok(()))));
            assert_eq!(archive.first_index(), Some(3));
            assert_eq!(
                archive.get(Identifier::Key(&U64::new(3))).await.unwrap(),
                Some(13)
            );

            // The first sync in section 4 would normally publish section 0's marker.
            let (archive, receipt) = archive.put_start_sync(4, U64::new(4), &14).await.unwrap();
            receipt.await.unwrap();
            calls.clear();

            // Even one write to clear a marker would fail. The live key must disappear immediately.
            faults.allow(0);
            let (archive, removal) = archive.start_prune(4).await.unwrap();
            assert!(removal.peek().is_none());
            assert!(!faults.failed());
            assert!(calls.snapshot().writes.is_empty());
            assert_eq!(deletes.follows(), vec![false]);
            assert_eq!(archive.first_index(), Some(4));
            assert_eq!(
                archive.get(Identifier::Key(&U64::new(3))).await.unwrap(),
                None
            );
            assert_eq!(context.scan(&cfg.key_partition).await.unwrap().len(), 2);

            // A new open could queue behind the deletion. This write uses the open section.
            faults.disarm();
            let (archive, receipt) = archive.put_start_sync(5, U64::new(5), &15).await.unwrap();
            receipt.await.unwrap();
            assert_eq!(deletes.len(), 1);
            assert!(calls.snapshot().removes.is_empty());

            // Each reference disappears before the bytes it addresses.
            deletes.release(&storage.inner).await;
            removal.await.unwrap();
            let name = Some(0u64.to_be_bytes().to_vec());
            assert_eq!(
                calls.snapshot().removes,
                vec![
                    (cfg.key_partition, name.clone()),
                    (cfg.value_partition, name)
                ]
            );
            drop(archive);
            let archive = SectionArchive::init(context.child("reopen"), section_config())
                .await
                .unwrap();
            assert_eq!(archive.ranges().collect::<Vec<_>>(), vec![(4, 5)]);
            assert_eq!(archive.get(Identifier::Index(5)).await.unwrap(), Some(15));
        });
    }

    /// Only a real retirement defers the boundary marker. Both cases must recover every
    /// acknowledged append, including one made after the prune.
    #[rstest]
    #[case::retired(true)]
    #[case::gap(false)]
    #[test_traced]
    fn test_reopen_partly_pruned_section_with_an_unfinished_append(#[case] wrote_zero: bool) {
        let (_, checkpoint) =
            deterministic::Runner::default().start_and_recover(move |context| async move {
                // The same floor either hides index 0 or crosses a gap.
                let pending = PendingSyncs::default();
                let delayed = DelayedSyncContext {
                    inner: context,
                    pending: pending.clone(),
                };
                let mut archive = SectionArchive::init(delayed, section_config())
                    .await
                    .unwrap();
                if wrote_zero {
                    archive = archive.put(0, U64::new(0), &10).await.unwrap();
                }
                let archive = drive_pending_syncs(&pending, archive.put_sync(1, U64::new(1), &11))
                    .await
                    .unwrap();
                let archive = archive.prune(1).await.unwrap();
                assert_eq!(archive.first_index(), Some(1));

                // Acknowledge a new record in section 0 before writing to its successor.
                let (archive, receipt) = archive.put_start_sync(2, U64::new(2), &12).await.unwrap();
                drive_pending_syncs(&pending, receipt).await.unwrap();

                // Section 4 always needs two data syncs. Only the gap permits a marker for 0.
                let before = pending.starts();
                let archive = drive_pending_syncs(&pending, archive.put_sync(4, U64::new(4), &14))
                    .await
                    .unwrap();
                assert_eq!(pending.starts() - before, if wrote_zero { 2 } else { 3 });

                // Crash before the next append to section 0 is acknowledged.
                let (_archive, mut receipt) =
                    archive.put_start_sync(3, U64::new(3), &13).await.unwrap();
                assert!(poll!(&mut receipt).is_pending());
            });

        // The in-memory floor resets. The acknowledged write survives with or without a marker.
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let archive = SectionArchive::init(context, section_config())
                .await
                .unwrap();
            assert_eq!(
                archive.get(Identifier::Index(0)).await.unwrap(),
                wrote_zero.then_some(10)
            );
            for index in [1, 2, 4] {
                assert_eq!(
                    archive.get(Identifier::Index(index)).await.unwrap(),
                    Some(10 + index)
                );
            }
            assert_eq!(archive.get(Identifier::Index(3)).await.unwrap(), None);
        });
    }

    /// Deferring the partly pruned section leaves other idle sections eligible for a marker.
    #[test_traced]
    fn test_only_the_partly_pruned_section_defers_its_marker() {
        let (_, checkpoint) =
            deterministic::Runner::default().start_and_recover(|context| async move {
                // Retire index 0 but keep 1 live before writing to sections 4 and 8.
                let archive = SectionArchive::init(context, section_config())
                    .await
                    .unwrap();
                let archive = archive.put(0, U64::new(0), &10).await.unwrap();
                let archive = archive.put_sync(1, U64::new(1), &11).await.unwrap();
                let archive = archive.prune(1).await.unwrap();
                let archive = archive.put_sync(4, U64::new(4), &14).await.unwrap();
                archive.put_sync(8, U64::new(8), &18).await.unwrap();
            });

        // Read the durable markers before archive recovery can publish new ones.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let markers = Metadata::<_, U64, u64>::init(
                context,
                metadata::Config {
                    partition: section_config().metadata_partition,
                    codec_config: (),
                },
            )
            .await
            .unwrap();
            assert_eq!(markers.get(&U64::new(0)), None);
            assert_eq!(markers.get(&U64::new(4)), Some(&1));
            assert_eq!(markers.get(&U64::new(8)), None);
        });
    }

    /// A prune that races marker publication must wait for it before clearing the marker.
    #[rstest]
    #[case::published(false)]
    #[case::failed(true)]
    #[test_traced]
    fn test_prune_waits_for_marker_publication(#[case] fail: bool) {
        let runner = deterministic::Runner::timed(Duration::from_secs(10));
        let (_, checkpoint) = runner.start_and_recover(move |context| async move {
            // Sync the data, then start publishing the partly pruned section's marker.
            let pending = PendingSyncs::default();
            let (storage, deletes) = DeferredRemoveContext::new(DelayedSyncContext {
                inner: context.child("storage"),
                pending: pending.clone(),
            });
            let archive = SectionArchive::init(storage.child("archive"), section_config())
                .await
                .unwrap();
            let archive = drive_pending_syncs(&pending, archive.put_sync(0, U64::new(0), &10))
                .await
                .unwrap();
            let (archive, _) = archive.start_prune(1).await.unwrap();
            let (archive, _) = archive.start_sync().await.unwrap();
            let publish = next_pending_sync(&pending);

            // Only the prune polls the outstanding publication. Hold the clearing sync separately.
            pending.arm();
            let clear = next_pending_sync(&pending);
            let prune = context
                .child("prune")
                .spawn(move |_| archive.start_prune(4));
            publish.blocked.await.unwrap();
            assert_eq!(pending.calls(), 0);
            assert!(deletes.is_empty());

            // A failed publication must stop both the clear and the deletion.
            if fail {
                publish.release.send(Err(RError::WriteFailed)).unwrap();
                assert!(matches!(
                    prune.await.unwrap(),
                    Err(Error::Metadata(metadata::Error::Runtime(
                        RError::WriteFailed
                    )))
                ));
                assert_eq!(pending.calls(), 0);
                assert!(deletes.is_empty());
                return;
            }

            // The marker must be durably cleared before either file can be removed.
            publish.release.send(Ok(())).unwrap();
            clear.blocked.await.unwrap();
            assert!(deletes.is_empty());
            clear.release.send(Ok(())).unwrap();
            let (_, removal) = prune.await.unwrap().unwrap();
            assert_eq!(deletes.len(), 1);
            deletes.release(&storage.inner).await;
            removal.await.unwrap();
        });

        // Check both files before recovery can discard an orphan, then reopen the archive.
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let cfg = section_config();
            for partition in [&cfg.key_partition, &cfg.value_partition] {
                assert_eq!(
                    context.scan(partition).await.unwrap().len(),
                    usize::from(fail)
                );
            }
            let archive = SectionArchive::init(context, cfg).await.unwrap();
            assert_eq!(
                archive.get(Identifier::Index(0)).await.unwrap(),
                fail.then_some(10)
            );
        });
    }

    /// A failed marker update leaves both files in place and submits no removal.
    #[test_traced]
    fn test_published_marker_must_retire_before_deletion() {
        deterministic::Runner::default().start(|context| async move {
            // The partial prune leaves section 0 on disk.
            let pending = PendingSyncs::default();
            pending.unblock();
            let (storage, deletes) = DeferredRemoveContext::new(DelayedSyncContext {
                inner: context.child("storage"),
                pending: pending.clone(),
            });
            let cfg = section_config();
            let archive = SectionArchive::init(storage, cfg.clone()).await.unwrap();
            let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
            let (archive, _) = archive.start_prune(1).await.unwrap();

            // With no new writes, a sync can publish section 0's marker.
            let archive = archive.sync().await.unwrap();

            // Stop the prune at the durability barrier for clearing that marker.
            pending.arm();
            let mut prune = pin!(archive.start_prune(4));
            while pending.calls() == 0 {
                assert!(poll!(prune.as_mut()).is_pending());
                reschedule().await;
            }
            assert!(deletes.is_empty());

            // A failed barrier must leave both files available for recovery.
            fail_pending_syncs(&pending);
            assert!(matches!(prune.await, Err(Error::Metadata(_))));
            assert!(deletes.is_empty());
            assert_eq!(context.scan(&cfg.key_partition).await.unwrap().len(), 1);
            assert_eq!(context.scan(&cfg.value_partition).await.unwrap().len(), 1);
        });
    }

    /// A failure of either file's sync reaches the original receipt and prevents deletion.
    #[rstest]
    #[case::index(true)]
    #[case::values(false)]
    #[test_traced]
    fn test_failed_sync_never_submits_deletion(#[case] fail_index: bool) {
        deterministic::Runner::default().start(move |context| async move {
            // Fail only one side of the joint sync, leaving the receipt outstanding.
            let cfg = section_config();
            let (storage, deletes) = DeferredRemoveContext::new(SyncFaultContext {
                inner: context,
                fail_partition: if fail_index {
                    cfg.key_partition.clone()
                } else {
                    cfg.value_partition.clone()
                },
            });
            let archive = SectionArchive::init(storage, cfg).await.unwrap();
            let (archive, receipt) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();

            // Even a successful index sync cannot release the pair if the value sync fails.
            assert!(matches!(
                archive.start_prune(4).await,
                Err(Error::Journal(JournalError::Runtime(RError::Io(_))))
            ));
            assert!(matches!(receipt.await, Err(RError::Io(_))));
            assert!(deletes.is_empty());
        });
    }

    /// An inline removal failure must reach the prune that submitted the batch.
    #[test_traced]
    fn test_start_prune_reports_inline_failure() {
        deterministic::Runner::default().start(|context| async move {
            // Sync the record before injecting a fault in the first removal.
            let archive = SectionArchive::init(context.child("archive"), section_config())
                .await
                .unwrap();
            let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
            context.storage().set_remove_rate(Some(probability!(1.0)));

            // Deterministic storage finishes the batch before returning its handle.
            assert!(matches!(
                archive.start_prune(4).await,
                Err(Error::Journal(JournalError::Runtime(RError::Io(_))))
            ));
        });
    }

    /// Operations that check the latest removal before doing any work.
    enum Mutation {
        Put,
        Sync,
        StartSync,
        Prune,
    }

    /// The next mutation sees a failure propagated through a queued batch, even on a no-op.
    #[rstest]
    #[case::put(Mutation::Put)]
    #[case::sync(Mutation::Sync)]
    #[case::start_sync(Mutation::StartSync)]
    #[case::prune(Mutation::Prune)]
    #[test_traced]
    fn test_failed_batch_stops_its_successor(#[case] mutation: Mutation) {
        deterministic::Runner::default().start(move |context| async move {
            // Queue two batches before either one can complete.
            let (storage, deletes, faults) = deferred_removals(context.child("storage"));
            let cfg = section_config();
            let archive = SectionArchive::init(storage.child("archive"), cfg.clone())
                .await
                .unwrap();
            let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
            let archive = archive.put_sync(4, U64::new(4), &14).await.unwrap();
            let (archive, _) = archive.start_prune(4).await.unwrap();
            let (archive, removal) = archive.start_prune(8).await.unwrap();
            assert_eq!(deletes.follows(), vec![false, true]);

            // Inject a fault only in the first batch and let the second run normally.
            faults.allow(0);
            assert!(deletes.release_one(&storage.inner).await);
            assert!(faults.failed());
            faults.disarm();
            assert!(deletes.release_one(&storage.inner).await);

            // The latest batch has settled. An ignored put or unchanged floor still checks it.
            let result = match mutation {
                Mutation::Put => archive.put(0, U64::new(0), &10).await.map(drop),
                Mutation::Sync => archive.sync().await.map(drop),
                Mutation::StartSync => archive.start_sync().await.map(drop),
                Mutation::Prune => archive.start_prune(8).await.map(drop),
            };
            assert!(matches!(
                result,
                Err(Error::Journal(JournalError::Runtime(RError::Io(_))))
            ));
            assert!(matches!(removal.await, Err(RError::Io(_))));
            for partition in [&cfg.key_partition, &cfg.value_partition] {
                assert_eq!(context.scan(partition).await.unwrap().len(), 2);
            }
        });
    }

    /// Destroy and prunes that release no new sections still wait for earlier deletions.
    #[rstest]
    #[case::same_floor(Some(4))]
    #[case::across_gap(Some(8))]
    #[case::destroy(None)]
    #[test_traced]
    fn test_wait_for_previous_removal(#[case] min: Option<u64>) {
        deterministic::Runner::default().start(move |context| async move {
            // Keep the first batch pending, with no further sections to prune.
            let (recorded, calls) = RecordingContext::new(context);
            let (storage, deletes, faults) = deferred_removals(recorded);
            let archive = SectionArchive::init(storage.child("archive"), section_config())
                .await
                .unwrap();
            let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
            let (archive, _) = archive.start_prune(4).await.unwrap();
            calls.clear();

            // Dropping the first handle leaves its batch pending. The same floor still covers it.
            let (archive, removal) = archive.start_prune(4).await.unwrap();
            assert!(removal.peek().is_none());
            assert_eq!(deletes.len(), 1);

            // Neither operation can finish while deletion is pending.
            let mut finish = pin!(async move {
                match min {
                    Some(min) => archive.prune(min).await.map(drop),
                    None => archive.destroy().await,
                }
            });
            assert!(poll!(finish.as_mut()).is_pending());

            // Fail the parked batch. Neither operation may start another removal.
            faults.allow(0);
            deletes.release(&storage.inner).await;
            assert!(faults.failed());
            faults.disarm();
            assert!(matches!(
                finish.await,
                Err(Error::Journal(JournalError::Runtime(RError::Io(_))))
            ));
            assert!(matches!(removal.await, Err(RError::Io(_))));
            assert!(calls.snapshot().removes.is_empty());
        });
    }

    /// A later durable write survives every interruption of a two-section deletion.
    #[test_traced]
    fn test_interrupted_removal_recovers_and_allows_name_reuse() {
        for completed in 0..=4 {
            let (_, checkpoint) =
                deterministic::Runner::default().start_and_recover(move |context| async move {
                    // Sync all three sections, then publish their markers on an empty sync.
                    let (recorded, calls) = RecordingContext::new(context);
                    let (storage, deletes, faults) = deferred_removals(recorded);
                    let cfg = section_config();
                    let mut archive = SectionArchive::init(storage.child("archive"), cfg.clone())
                        .await
                        .unwrap();
                    for index in [0, 4, 8] {
                        archive = archive
                            .put(index, U64::new(index), &(10 + index))
                            .await
                            .unwrap();
                    }
                    let archive = archive.sync().await.unwrap();
                    let archive = archive.sync().await.unwrap();

                    // Acknowledge another write before any file is removed.
                    let (archive, _) = archive.start_prune(8).await.unwrap();
                    let archive = archive.put_sync(9, U64::new(9), &19).await.unwrap();
                    assert_eq!(deletes.len(), 1);

                    // At zero, crash with the batch still parked. Otherwise stop at each unlink.
                    //
                    // completed    0        1        2          3          4
                    //                keys 0   keys 4   values 0   values 4
                    if completed > 0 {
                        faults.allow(completed);
                        deletes.release(&storage.inner).await;
                        let result = archive.wait_for_removals().await;
                        if completed == 4 {
                            result.unwrap();
                        } else {
                            assert!(matches!(
                                result,
                                Err(Error::Journal(JournalError::Runtime(RError::Io(_))))
                            ));
                        }
                    }
                    let keys = &cfg.key_partition;
                    let values = &cfg.value_partition;
                    let removals = [(keys, 0u64), (keys, 4), (values, 0), (values, 4)].map(
                        |(partition, section)| {
                            (partition.clone(), Some(section.to_be_bytes().to_vec()))
                        },
                    );
                    assert_eq!(calls.snapshot().removes, &removals[..completed as usize]);
                });

            deterministic::Runner::from(checkpoint).start(move |context| async move {
                // Surviving indexes recover their values. Recovery removes any orphan values.
                let cfg = section_config();
                let archive = SectionArchive::init(context.child("restart"), cfg.clone())
                    .await
                    .unwrap();
                let keys = context.scan(&cfg.key_partition).await.unwrap();
                assert_eq!(context.scan(&cfg.value_partition).await.unwrap(), keys);
                for (index, present) in [
                    (0, completed == 0),
                    (4, completed < 2),
                    (8, true),
                    (9, true),
                ] {
                    assert_eq!(
                        archive.get(Identifier::Index(index)).await.unwrap(),
                        present.then_some(10 + index)
                    );
                }

                // Reusing a deleted section must expose only the new value. A surviving index
                // keeps its original value because a duplicate put does nothing.
                drop(archive.put_sync(0, U64::new(7), &70).await.unwrap());
                let archive = SectionArchive::init(context.child("reopen"), section_config())
                    .await
                    .unwrap();
                assert_eq!(
                    archive.get(Identifier::Index(0)).await.unwrap(),
                    Some(if completed == 0 { 10 } else { 70 })
                );
                assert_eq!(archive.get(Identifier::Index(9)).await.unwrap(), Some(19));
            });
        }
    }

    #[test_traced]
    fn test_archive_compression_then_none() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the archive
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: FourCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: Some(3),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(DEFAULT_ITEMS_PER_SECTION),
            };
            let mut archive = Archive::init(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize archive");

            // Put the key-data pair
            let index = 1u64;
            let key = test_key("testkey");
            let data = 1;
            archive = archive
                .put(index, key.clone(), &data)
                .await
                .expect("Failed to put data");

            // Sync and drop the archive
            let archive = archive.sync().await.expect("Failed to sync archive");
            drop(archive);

            // Initialize the archive again without compression.
            // Index journal replay succeeds (no compression), but value reads will fail.
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: FourCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(DEFAULT_ITEMS_PER_SECTION),
            };
            let archive =
                Archive::<_, _, FixedBytes<64>, i32>::init(context.child("second"), cfg.clone())
                    .await
                    .unwrap();

            // Getting the value should fail because compression settings mismatch.
            // Without compression, the codec sees extra bytes after decoding the value
            // (because the compressed data doesn't match the expected format).
            let result: Result<Option<i32>, _> = archive.get(Identifier::Index(index)).await;
            assert!(matches!(
                result,
                Err(Error::Journal(JournalError::Codec(CodecError::ExtraData(
                    _
                ))))
            ));
        });
    }

    #[test_traced]
    fn test_archive_overlapping_key_basic() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the archive
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: FourCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(DEFAULT_ITEMS_PER_SECTION),
            };
            let mut archive = Archive::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize archive");

            let index1 = 1u64;
            let key1 = test_key("keys1");
            let data1 = 1;
            let index2 = 2u64;
            let key2 = test_key("keys2");
            let data2 = 2;

            // Put the key-data pair
            archive = archive
                .put(index1, key1.clone(), &data1)
                .await
                .expect("Failed to put data");

            // Put the key-data pair
            archive = archive
                .put(index2, key2.clone(), &data2)
                .await
                .expect("Failed to put data");

            // Get the data back
            let retrieved = archive
                .get(Identifier::Key(&key1))
                .await
                .expect("Failed to get data")
                .expect("Data not found");
            assert_eq!(retrieved, data1);

            // Get the data back
            let retrieved = archive
                .get(Identifier::Key(&key2))
                .await
                .expect("Failed to get data")
                .expect("Data not found");
            assert_eq!(retrieved, data2);

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 2));
            assert!(buffer.contains("unnecessary_reads_total 1"));
            assert!(buffer.contains("gets_total 2"));
        });
    }

    #[test_traced]
    fn test_archive_overlapping_key_multiple_sections() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the archive
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: FourCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(DEFAULT_ITEMS_PER_SECTION),
            };
            let mut archive = Archive::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize archive");

            let index1 = 1u64;
            let key1 = test_key("keys1");
            let data1 = 1;
            let index2 = 2_000_000u64;
            let key2 = test_key("keys2");
            let data2 = 2;

            // Put the key-data pair
            archive = archive
                .put(index1, key1.clone(), &data1)
                .await
                .expect("Failed to put data");

            // Put the key-data pair
            archive = archive
                .put(index2, key2.clone(), &data2)
                .await
                .expect("Failed to put data");

            // Get the data back
            let retrieved = archive
                .get(Identifier::Key(&key1))
                .await
                .expect("Failed to get data")
                .expect("Data not found");
            assert_eq!(retrieved, data1);

            // Get the data back
            let retrieved = archive
                .get(Identifier::Key(&key2))
                .await
                .expect("Failed to get data")
                .expect("Data not found");
            assert_eq!(retrieved, data2);
        });
    }

    #[test_traced]
    fn test_archive_prune_keys() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the archive
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: FourCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(1), // no mask - each item is its own section
            };
            let mut archive = Archive::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize archive");

            // Insert multiple keys across different sections
            let keys = vec![
                (1u64, test_key("key1-blah"), 1),
                (2u64, test_key("key2-blah"), 2),
                (3u64, test_key("key3-blah"), 3),
                (4u64, test_key("key3-bleh"), 3),
                (5u64, test_key("key4-blah"), 4),
            ];

            for (index, key, data) in &keys {
                archive = archive
                    .put(*index, key.clone(), data)
                    .await
                    .expect("Failed to put data");
            }

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 5));

            // Prune sections less than 3
            archive = archive.prune(3).await.expect("Failed to prune");

            // Ensure keys 1 and 2 are no longer present
            for (index, key, data) in keys {
                let retrieved = archive
                    .get(Identifier::Key(&key))
                    .await
                    .expect("Failed to get data");
                if index < 3 {
                    assert!(retrieved.is_none());
                } else {
                    assert_eq!(retrieved.expect("Data not found"), data);
                }
            }

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 3));
            assert!(has_metric_value(&buffer, "indices_pruned_total", 2));
            assert!(has_metric_value(&buffer, "keys_tracked", 3));

            // Try to prune older section
            archive = archive.prune(2).await.expect("Failed to prune");

            // Try to prune current section again
            archive = archive.prune(3).await.expect("Failed to prune");

            // Storing a key that shares a pruned key's translated key adds one tracked key
            archive = archive
                .put(6, test_key("key2-blfh"), &5)
                .await
                .expect("Failed to put data");

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 4));
            assert!(has_metric_value(&buffer, "indices_pruned_total", 2));
            assert!(has_metric_value(&buffer, "keys_tracked", 4));

            // A put below the prune floor is satisfied without storing
            let archive = archive
                .put(1, test_key("key1-blah"), &1)
                .await
                .expect("Failed to put below floor");
            assert_eq!(
                archive
                    .get(Identifier::Key(&test_key("key1-blah")))
                    .await
                    .expect("Failed to get data"),
                None
            );

            // With no earlier pending writes, the below-floor sync combinators complete without
            // storing the pruned item.
            let (archive, handle) = archive
                .put_start_sync(1, test_key("key1-blah"), &1)
                .await
                .expect("Failed to put_start_sync below floor");
            handle.await.expect("handle must resolve");
            let archive = archive
                .put_sync(2, test_key("key2-blfh"), &2)
                .await
                .expect("Failed to put_sync below floor");
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), None);
            assert_eq!(archive.get(Identifier::Index(2)).await.unwrap(), None);
        });
    }

    fn test_archive_keys_and_restart(num_keys: usize) -> String {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            // Initialize the archive
            let items_per_section = 256u64;
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: TwoCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(items_per_section),
            };
            let mut archive = Archive::init(
                context.child("init").with_attribute("index", 1),
                cfg.clone(),
            )
            .await
            .expect("Failed to initialize archive");

            // Insert multiple keys across different sections
            let mut keys = BTreeMap::new();
            while keys.len() < num_keys {
                let index = keys.len() as u64;
                let mut key = [0u8; 64];
                context.fill(&mut key);
                let key = FixedBytes::new(key);
                let mut data = [0u8; 1024];
                context.fill(&mut data);
                let data = FixedBytes::new(data);

                archive = archive
                    .put(index, key.clone(), &data)
                    .await
                    .expect("Failed to put data");
                keys.insert(key, (index, data));
            }

            // Ensure all keys can be retrieved
            for (key, (index, data)) in &keys {
                let retrieved = archive
                    .get(Identifier::Index(*index))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, data);
                let retrieved = archive
                    .get(Identifier::Key(key))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, data);
            }

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", num_keys));
            assert!(has_metric_value(&buffer, "keys_tracked", num_keys));

            // Sync and drop the archive
            let archive = archive.sync().await.expect("Failed to sync archive");
            drop(archive);

            // Reinitialize the archive
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: TwoCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(items_per_section),
            };
            let mut archive = Archive::<_, _, _, FixedBytes<1024>>::init(
                context.child("init").with_attribute("index", 2),
                cfg.clone(),
            )
            .await
            .expect("Failed to initialize archive");

            // Ensure all keys can be retrieved
            for (key, (index, data)) in &keys {
                let retrieved = archive
                    .get(Identifier::Index(*index))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, data);
                let retrieved = archive
                    .get(Identifier::Key(key))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, data);
            }

            // Prune first half
            let min = (keys.len() / 2) as u64;
            archive = archive.prune(min).await.expect("Failed to prune");

            // Ensure all keys can be retrieved that haven't been pruned
            let mut removed = 0;
            for (key, (index, data)) in keys {
                if index >= min {
                    let retrieved = archive
                        .get(Identifier::Key(&key))
                        .await
                        .expect("Failed to get data")
                        .expect("Data not found");
                    assert_eq!(retrieved, data);

                    // Check range
                    let (current_end, start_next) = archive.next_gap(index);
                    assert_eq!(current_end.unwrap(), num_keys as u64 - 1);
                    assert!(start_next.is_none());
                } else {
                    let retrieved = archive
                        .get(Identifier::Key(&key))
                        .await
                        .expect("Failed to get data");
                    assert!(retrieved.is_none());
                    removed += 1;

                    // Check range
                    let (current_end, start_next) = archive.next_gap(index);
                    assert!(current_end.is_none());
                    assert_eq!(start_next.unwrap(), min);
                }
            }

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(
                &buffer,
                "items_tracked",
                num_keys - removed
            ));
            assert!(has_metric_value(&buffer, "indices_pruned_total", removed));
            assert!(has_metric_value(
                &buffer,
                "keys_tracked",
                num_keys - removed
            ));

            context.auditor().state()
        })
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_archive_many_keys_and_restart() {
        test_archive_keys_and_restart(100_000);
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_determinism() {
        let state1 = test_archive_keys_and_restart(5_000);
        let state2 = test_archive_keys_and_restart(5_000);
        assert_eq!(state1, state2);
    }

    /// Regression: when the same key is stored at multiple indices and the
    /// earlier index is pruned, a subsequent `get`/`has` by key must resolve
    /// to the surviving, non-pruned entry rather than report the pruned one.
    /// Callers such as consensus's marshal cache rely on this to retain a
    /// reproposal of the same block at a later index even after the
    /// earlier index's retention window closes.
    #[test_traced]
    fn test_archive_key_lookup_skips_pruned_duplicates() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: FourCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(1),
            };
            let mut archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            // Same key stored at two different indices. Distinct values only
            // to make it observable which entry wins; a real caller would
            // store the same value (e.g. the same block) at both indices.
            let key = test_key("dupe-key");
            archive = archive.put(2, key.clone(), &20).await.unwrap();
            archive = archive.put(5, key.clone(), &50).await.unwrap();

            // Before pruning, either entry is a permitted answer per the
            // trait contract. The implementation happens to return the
            // earlier index, but we only assert a value is present.
            assert!(archive.get(Identifier::Key(&key)).await.unwrap().is_some());
            assert!(archive.has(Identifier::Key(&key)).await.unwrap());

            // Prune the earlier index (section 2). The later index must be
            // the sole surviving answer.
            archive = archive.prune(3).await.unwrap();
            let got = archive.get(Identifier::Key(&key)).await.unwrap();
            assert_eq!(
                got,
                Some(50),
                "key lookup must skip the pruned entry and return the surviving one"
            );
            assert!(archive.has(Identifier::Key(&key)).await.unwrap());

            // Prune past the later index too, so nothing survives.
            let archive = archive.prune(6).await.unwrap();
            assert_eq!(archive.get(Identifier::Key(&key)).await.unwrap(), None);
            assert!(!archive.has(Identifier::Key(&key)).await.unwrap());
        });
    }

    #[test_traced]
    fn test_get_all_after_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: FourCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(1),
            };
            let mut archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            archive = archive.put_multi(1, test_key("aaa"), &10).await.unwrap();
            archive = archive.put_multi(1, test_key("bbb"), &20).await.unwrap();
            archive = archive.put_multi(3, test_key("ccc"), &30).await.unwrap();

            // Prune below index 3
            let archive = archive.prune(3).await.unwrap();

            // Pruned index returns None
            let all = archive.get_all(1).await.unwrap();
            assert_eq!(all, None);

            // Surviving index still works
            let all = archive.get_all(3).await.unwrap();
            assert_eq!(all, Some(vec![30]));
        });
    }

    #[test_traced]
    fn test_has_at() {
        let executor = deterministic::Runner::default();
        let (_, checkpoint) = executor.start_and_recover(|context| async move {
            let cfg = test_config("test", NZU64!(2), FourCap);
            let mut archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            // Vacant index
            assert!(!archive.has_at(1, &test_key("aaaa1")).await.unwrap());

            // Exact key at the index
            archive = archive.put_multi(1, test_key("aaaa1"), &10).await.unwrap();
            assert!(archive.has_at(1, &test_key("aaaa1")).await.unwrap());

            // Same key is not reported at other indices
            assert!(!archive.has_at(2, &test_key("aaaa1")).await.unwrap());

            // A translated-key collision (FourCap shares the "aaaa" prefix)
            // must not produce a false positive
            assert!(!archive.has_at(1, &test_key("aaaa2")).await.unwrap());

            // A second entry at the same index is visible alongside the first
            archive = archive.put_multi(1, test_key("aaaa2"), &20).await.unwrap();
            assert!(archive.has_at(1, &test_key("aaaa1")).await.unwrap());
            assert!(archive.has_at(1, &test_key("aaaa2")).await.unwrap());

            // A different key at an occupied index is absent
            assert!(!archive.has_at(1, &test_key("bbbb")).await.unwrap());

            archive = archive.put_multi(3, test_key("cccc"), &30).await.unwrap();
            archive.sync().await.unwrap();
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let cfg = test_config("test", NZU64!(2), FourCap);
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .expect("Failed to reopen archive");

            // Replay rebuilds both entries at the shared index
            assert!(archive.has_at(1, &test_key("aaaa1")).await.unwrap());
            assert!(archive.has_at(1, &test_key("aaaa2")).await.unwrap());
            assert!(!archive.has_at(1, &test_key("bbbb")).await.unwrap());

            // Pruned indices report absent
            let archive = archive.prune(2).await.unwrap();
            assert!(!archive.has_at(1, &test_key("aaaa1")).await.unwrap());
            assert!(!archive.has_at(1, &test_key("aaaa2")).await.unwrap());
            assert!(archive.has_at(3, &test_key("cccc")).await.unwrap());

            archive.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_has_key() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_config("test", NZU64!(2), FourCap);
            let mut archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            // Absent key
            let key = test_key("aaaa1");
            assert!(!archive.has(Identifier::Key(&key)).await.unwrap());

            // Exact key
            archive = archive.put(1, key.clone(), &10).await.unwrap();
            assert!(archive.has(Identifier::Key(&key)).await.unwrap());

            // A translated-key collision (FourCap shares the "aaaa" prefix)
            // must not produce a false positive
            let collision = test_key("aaaa2");
            assert!(!archive.has(Identifier::Key(&collision)).await.unwrap());
            archive = archive.put(2, collision.clone(), &20).await.unwrap();
            assert!(archive.has(Identifier::Key(&collision)).await.unwrap());

            // Drop both colliding keys and retain index 4.
            archive = archive.put(4, test_key("cccc"), &30).await.unwrap();
            let archive = archive.prune(4).await.unwrap();
            assert!(!archive.has(Identifier::Key(&key)).await.unwrap());
            assert!(!archive.has(Identifier::Key(&collision)).await.unwrap());
            assert!(
                archive
                    .has(Identifier::Key(&test_key("cccc")))
                    .await
                    .unwrap()
            );

            archive.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_put_multi_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                translator: FourCap,
                metadata_partition: "test-metadata".into(),
                key_partition: "test-index".into(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value".into(),
                codec_config: (),
                compression: None,
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_section: NZU64!(1),
            };
            let mut archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("Failed to initialize archive");

            // Two items at index 1, one at index 3
            archive = archive.put_multi(1, test_key("aaa"), &10).await.unwrap();
            archive = archive.put_multi(1, test_key("bbb"), &20).await.unwrap();
            archive = archive.put_multi(3, test_key("ccc"), &30).await.unwrap();

            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 2));

            // Prune below index 3
            let archive = archive.prune(3).await.unwrap();

            // Both items at index 1 are gone
            assert_eq!(
                archive
                    .get(Identifier::Key(&test_key("aaa")))
                    .await
                    .unwrap(),
                None
            );
            assert_eq!(
                archive
                    .get(Identifier::Key(&test_key("bbb")))
                    .await
                    .unwrap(),
                None
            );

            // Item at index 3 survives
            assert_eq!(
                archive
                    .get(Identifier::Key(&test_key("ccc")))
                    .await
                    .unwrap(),
                Some(30)
            );

            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 1));
            assert!(has_metric_value(&buffer, "indices_pruned_total", 1));

            // put_multi below the prune floor is satisfied without storing
            let archive = archive
                .put_multi(2, test_key("ddd"), &40)
                .await
                .expect("Failed to put below floor");
            assert_eq!(
                archive
                    .get(Identifier::Key(&test_key("ddd")))
                    .await
                    .expect("Failed to get data"),
                None
            );

            // With no earlier pending writes, put_multi_start_sync below the prune floor returns
            // a ready handle without storing the pruned item.
            let (archive, handle) = archive
                .put_multi_start_sync(2, test_key("ddd"), &41)
                .await
                .expect("Failed to put_multi_start_sync below floor");
            handle.await.expect("handle must resolve");
            assert_eq!(archive.get_all(2).await.expect("Failed to get data"), None);

            // put_multi_sync below the prune floor stores nothing.
            let archive = archive
                .put_multi_sync(2, test_key("ddd"), &42)
                .await
                .expect("Failed to put_multi_sync below floor");
            assert_eq!(archive.get_all(2).await.expect("Failed to get data"), None);
        });
    }

    #[test_traced]
    fn test_prune_retires_keys() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Each key has its own EightCap translation, so `keys_tracked` equals the retained
            // records only if prune removed every pruned record's handle.
            let cfg = test_config("test", NZU64!(4), EightCap);
            let mut archive = Archive::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize archive");
            let key = |index: u64| test_key(&format!("{index:04x}"));
            for batch in 0..32u64 {
                let first = batch * 16;
                for index in first..first + 16 {
                    archive = archive
                        .put(index, key(index), &(index as i32))
                        .await
                        .expect("Failed to put data");
                }
                archive = archive.prune(first).await.expect("Failed to prune");

                // The key index holds exactly the retained window.
                let buffer = context.encode();
                assert!(has_metric_value(&buffer, "items_tracked", 16));
                assert!(has_metric_value(&buffer, "keys_tracked", 16));
                assert_eq!(
                    archive.get(Identifier::Key(&key(first))).await.unwrap(),
                    Some(first as i32)
                );
                if first > 0 {
                    assert_eq!(
                        archive.get(Identifier::Key(&key(first - 1))).await.unwrap(),
                        None
                    );
                }

                // A partial prune immediately retires the hidden key.
                archive = archive.prune(first + 1).await.expect("Failed to prune");
                assert!(has_metric_value(&context.encode(), "keys_tracked", 15));
            }

            // Restart rebuilds the retained window, and pruning everything empties it.
            archive.sync().await.expect("Failed to sync archive");
            let archive = Archive::init(context.child("reopened"), cfg)
                .await
                .expect("Failed to initialize archive");
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "reopened_keys_tracked", 16));
            assert_eq!(
                archive.get(Identifier::Key(&key(511))).await.unwrap(),
                Some(511)
            );
            assert_eq!(archive.get(Identifier::Key(&key(495))).await.unwrap(), None);
            let archive = archive.prune(512).await.expect("Failed to prune");
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "reopened_items_tracked", 0));
            assert!(has_metric_value(&buffer, "reopened_keys_tracked", 0));
            assert_eq!(archive.get(Identifier::Key(&key(511))).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn test_prune_keeps_colliding_retained_keys() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Each pruned key shares its translated key with a retained record, whether another
            // key, a put_multi value, or the same key stored on both sides of the floor.
            let cfg = test_config("test", NZU64!(4), FourCap);
            let mut archive = Archive::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize archive");
            archive = archive.put(1, test_key("head-pruned"), &10).await.unwrap();
            archive = archive.put(5, test_key("head-kept"), &50).await.unwrap();
            archive = archive
                .put_multi(5, test_key("tail-kept"), &51)
                .await
                .unwrap();
            archive = archive.put(2, test_key("tail-pruned"), &20).await.unwrap();
            archive = archive.put_multi(1, test_key("same"), &60).await.unwrap();
            archive = archive.put_multi(5, test_key("same"), &61).await.unwrap();
            archive = archive.prune(5).await.expect("Failed to prune");

            let expected = [
                ("head-kept", Some(50)),
                ("tail-kept", Some(51)),
                ("same", Some(61)),
                ("head-pruned", None),
                ("tail-pruned", None),
            ];
            assert_eq!(archive.get_all(5).await.unwrap(), Some(vec![50, 51, 61]));
            for (key, value) in expected {
                assert_eq!(
                    archive.get(Identifier::Key(&test_key(key))).await.unwrap(),
                    value,
                    "{key}"
                );
            }
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 1));
            assert!(has_metric_value(&buffer, "keys_tracked", 3));
            assert!(has_metric_value(&buffer, "indices_pruned_total", 2));

            // The retained entries survive a restart.
            archive.sync().await.expect("Failed to sync archive");
            let archive = Archive::init(context.child("reopened"), cfg)
                .await
                .expect("Failed to initialize archive");
            assert_eq!(archive.get_all(5).await.unwrap(), Some(vec![50, 51, 61]));
            for (key, value) in expected {
                assert_eq!(
                    archive.get(Identifier::Key(&test_key(key))).await.unwrap(),
                    value,
                    "{key}"
                );
            }
            assert!(has_metric_value(
                &context.encode(),
                "reopened_keys_tracked",
                3
            ));
        });
    }

    /// Store `index` as the value of each of `indices` and sync.
    async fn fill<E: crate::Context>(
        mut archive: Archive<FourCap, E, FixedBytes<64>, i32>,
        indices: impl IntoIterator<Item = u64>,
    ) -> Archive<FourCap, E, FixedBytes<64>, i32> {
        for index in indices {
            archive = archive
                .put(index, test_key(&index.to_string()), &(index as i32))
                .await
                .expect("test write must succeed");
        }
        archive.sync().await.expect("test writes must sync")
    }

    #[test]
    fn test_reader_is_shareable() {
        fn assert_shareable<T: Clone + Send + Sync + 'static>(_: &T) {}
        fn assert_send<T: Send>(_: T) {}

        // A scoped read needs no static bound on the decoded value.
        fn scoped<T: Translator, E: crate::Context, K: Array, V: CodecShared>(
            archive: &Archive<T, E, K, V>,
        ) -> Reader<E, K, V> {
            let reader = archive.reader();
            assert_send(reader.get(0));
            reader
        }

        // A reader with a static value type can move to another task.
        fn check<T: Translator, E: crate::Context, K: Array, V: CodecShared + 'static>(
            archive: &Archive<T, E, K, V>,
        ) {
            assert_shareable(&scoped(archive));
        }
        let _ = check::<FourCap, deterministic::Context, FixedBytes<64>, i32>;
    }

    #[test_traced]
    fn test_prepared_reads_follow_the_selected_record() {
        const FIRST: U64 = U64::new(1);
        const SECOND: U64 = U64::new(2);

        deterministic::Runner::default().start(|context| async move {
            // A translated key selects a candidate. Only its persisted key can prove a hit.
            let cfg = test_config("prepared-read", NZU64!(4), TwoCap);
            let mut archive = Archive::init(context.child("storage"), cfg).await.unwrap();
            assert!(matches!(
                archive.prepare_read_by_key(FIRST),
                Lookup::Missing
            ));
            archive = archive.put(1, FIRST, &10).await.unwrap();
            assert!(matches!(
                archive.prepare_read_by_key(FIRST),
                Lookup::Fallback
            ));
            assert!(archive.prepare_read_by_index(1).is_none());
            archive = archive.sync().await.unwrap();
            let Lookup::Read(miss) = archive.prepare_read_by_key(SECOND) else {
                panic!("one flushed candidate must yield a read");
            };
            assert_eq!(miss.await.unwrap(), None);
            let (_, hit) = archive.prepare_read_by_index(1).unwrap();
            assert_eq!(hit.await.unwrap(), 10);

            // Select both reads before any further writes, without polling either.
            let Lookup::Read(by_key) = archive.prepare_read_by_key(FIRST) else {
                panic!("one flushed candidate must yield a read");
            };
            let (key, by_index) = archive.prepare_read_by_index(1).unwrap();
            assert_eq!(key, FIRST);

            // Count the key collision and index hit. Neither pending read has started.
            let metrics = context.encode();
            assert!(has_metric_value(&metrics, "storage_gets_total", 2));
            assert!(has_metric_value(
                &metrics,
                "storage_unnecessary_reads_total",
                1
            ));

            // A second candidate makes both selections ambiguous.
            archive = archive
                .put_multi(1, SECOND, &11)
                .await
                .unwrap()
                .sync()
                .await
                .unwrap();
            assert!(matches!(
                archive.prepare_read_by_key(FIRST),
                Lookup::Fallback
            ));
            assert!(archive.prepare_read_by_index(1).is_none());
            assert_eq!(
                archive.get(Identifier::Key(&SECOND)).await.unwrap(),
                Some(11)
            );

            // Hide both records, then reuse the section slot and key for another value.
            archive = archive.prune(2).await.unwrap();
            assert!(matches!(
                archive.prepare_read_by_key(FIRST),
                Lookup::Missing
            ));
            assert!(archive.prepare_read_by_index(1).is_none());
            archive = archive.prune(4).await.unwrap();
            archive = archive.put_sync(4, FIRST, &40).await.unwrap();
            let Lookup::Read(new) = archive.prepare_read_by_key(FIRST) else {
                panic!("the new section must yield a read");
            };
            drop(archive);
            assert_eq!(new.await.unwrap(), Some(40));
            assert_eq!(by_key.await.unwrap(), Some(10));
            assert_eq!(by_index.await.unwrap(), 10);
        });
    }

    #[test_traced]
    fn test_reader_sees_flushed_data_only() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let cfg = test_config("reader", NZU64!(4), FourCap);
            let mut archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("test archive must open");
            let reader = archive.reader();
            assert_eq!(reader.get(1).await.unwrap(), None);
            assert!(!reader.has(1));

            // A put is a miss until a sync request flushes it.
            archive = archive.put(1, test_key("a"), &10).await.unwrap();
            assert_eq!(reader.get(1).await.unwrap(), None);
            assert!(!reader.has(1));

            // The request makes it readable while its sync is still parked.
            let handle;
            (archive, handle) = archive.start_sync().await.unwrap();
            assert!(!pending.lock().is_empty());
            assert_eq!(reader.get(1).await.unwrap(), Some(10));
            assert!(reader.has(1));

            // Later puts to the same section and to new ones are misses, and what was flushed
            // stays readable.
            archive = archive.put(2, test_key("b"), &20).await.unwrap();
            archive = archive.put(9, test_key("c"), &90).await.unwrap();
            archive = archive.put_multi(1, test_key("d"), &11).await.unwrap();
            for index in [2, 9] {
                assert_eq!(reader.get(index).await.unwrap(), None);
                assert!(!reader.has(index));
            }
            assert_eq!(reader.get(1).await.unwrap(), Some(10));

            // A blocking sync shows them to every clone of the reader. An index with several
            // values reads as its first.
            let clone = reader.clone();
            archive = drive_pending_syncs(&pending, archive.sync()).await.unwrap();
            handle.await.unwrap();
            for reader in [&reader, &clone, &archive.reader()] {
                for (index, value) in [(1, 10), (2, 20), (9, 90)] {
                    assert_eq!(reader.get(index).await.unwrap(), Some(value));
                    assert!(reader.has(index));
                }
                assert_eq!(reader.get(3).await.unwrap(), None);
                assert!(!reader.has(3));
            }

            // A request with nothing new leaves the view as it is.
            let (archive, handle) = archive.start_sync().await.unwrap();
            handle.await.unwrap();
            assert_eq!(reader.get(9).await.unwrap(), Some(90));
            drop(archive);
        });
    }

    #[test_traced]
    fn test_reader_concurrent_with_writes() {
        const ITEMS: u64 = 200;
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_config("concurrent", NZU64!(16), FourCap);
            let mut archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("test archive must open");

            // Read every index over and over until all of them are present. Each value read
            // must be the one stored at its index.
            let reader = archive.reader();
            let (started, first_pass) = oneshot::channel();
            let task = context.child("reader").spawn(move |_| async move {
                let mut started = Some(started);
                loop {
                    let mut present = 0;
                    for index in 0..ITEMS {
                        if let Some(value) = reader.get(index).await.unwrap() {
                            assert_eq!(value, index as i32);
                            assert!(reader.has(index));
                            present += 1;
                        }
                    }
                    if present == ITEMS {
                        return;
                    }
                    if let Some(started) = started.take() {
                        started.send(()).unwrap();
                    }
                    reschedule().await;
                }
            });
            first_pass.await.unwrap();

            // Write while the reader runs, flushing every few puts with either kind of sync.
            for index in 0..ITEMS {
                archive = archive
                    .put(index, test_key(&index.to_string()), &(index as i32))
                    .await
                    .unwrap();
                match index % 5 {
                    1 => {
                        let handle;
                        (archive, handle) = archive.start_sync().await.unwrap();
                        handle.await.unwrap();
                    }
                    3 => archive = archive.sync().await.unwrap(),
                    _ => {}
                }
            }
            archive = archive.sync().await.unwrap();
            task.await.unwrap();
            drop(archive);
        });
    }

    #[rstest::rstest]
    #[case::value(NZU64!(4))]
    #[case::cold_index(NZU64!(32))]
    #[test_traced]
    fn test_reader_prune_spares_loaded_view(#[case] items: NonZeroU64) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let gates = Gates::default();
            let context = DelayedReadContext {
                inner: context,
                pending: gates.clone(),
            };
            // A one-value cache holds only the last value appended, so a read of an earlier one
            // reaches its blob.
            let cfg = Config {
                value_cache: Some(ValueCache::new(NZUsize!(1))),
                ..test_config("prune", items, FourCap)
            };
            let cache = cfg.key_page_cache.clone();
            let archive = Archive::init(context.child("storage"), cfg)
                .await
                .expect("test archive must open");
            let retained = 2 * items.get();
            let mut archive = fill(archive, 0..retained).await;
            let reader = archive.reader();

            // A partial index page lives in the snapshot, so the gate holds the
            // value read. A full page misses the cache and stops at the index.
            cache.clear();
            let gated = gates.arm();
            let held = context.child("held").spawn({
                let reader = reader.clone();
                move |_| async move { reader.get(1).await }
            });
            gated.blocked.await.unwrap();

            // Publish a new section and prune the old ones while the read is parked.
            let end = retained + items.get();
            archive = fill(archive, retained..end).await;
            archive = archive.prune(retained).await.expect("prune must succeed");

            // Reads that start now miss the pruned indices and find the retained ones.
            for index in 0..retained {
                assert_eq!(reader.get(index).await.unwrap(), None);
                assert!(!reader.has(index));
            }
            for index in retained..end {
                assert_eq!(reader.get(index).await.unwrap(), Some(index as i32));
                assert!(reader.has(index));
            }

            // The parked read loaded its view before the prune and still returns the value.
            gated.release.send(()).unwrap();
            assert_eq!(held.await.unwrap().unwrap(), Some(1));
            drop(archive);
        });
    }

    #[test_traced]
    fn test_reader_misses_indices_below_prune() {
        deterministic::Runner::default().start(|context| async move {
            // One section holds every index.
            let cfg = test_config("partial", NZU64!(8), FourCap);
            let archive = Archive::init(context.child("storage"), cfg.clone())
                .await
                .expect("test archive must open");
            let mut archive = fill(archive, 0..6).await;
            let reader = archive.reader();

            // A prune inside the section hides the indices below it from reads that start
            // after it returned, without a sync.
            archive = archive.prune(3).await.expect("prune must succeed");
            for index in 0..6 {
                let expected = (index >= 3).then_some(index as i32);
                assert_eq!(reader.get(index).await.unwrap(), expected, "{index}");
                assert_eq!(reader.has(index), expected.is_some(), "{index}");
            }

            // A later flush of the section keeps them hidden. The put below the boundary is
            // ignored.
            archive = fill(archive, [1, 6]).await;
            assert_eq!(reader.get(1).await.unwrap(), None);
            assert_eq!(reader.get(2).await.unwrap(), None);
            assert_eq!(reader.get(6).await.unwrap(), Some(6));
            drop(archive);

            // The boundary is not stored. A reader of the reopened archive sees what the
            // retained section holds, as the archive does.
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                .await
                .expect("test archive must reopen");
            let reader = archive.reader();
            assert_eq!(reader.get(1).await.unwrap(), Some(1));
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), Some(1));
        });
    }

    #[test_traced]
    fn test_reader_closes_with_archive() {
        deterministic::Runner::default().start(|context| async move {
            let gates = Gates::default();
            let context = DelayedReadContext {
                inner: context,
                pending: gates.clone(),
            };
            // A one-value cache holds only the last value appended, so a read of an earlier one
            // reaches its blob.
            let cfg = Config {
                value_cache: Some(ValueCache::new(NZUsize!(1))),
                ..test_config("close", NZU64!(4), FourCap)
            };
            let archive = Archive::init(context.child("storage"), cfg.clone())
                .await
                .expect("test archive must open");
            let archive = fill(archive, 0..6).await;
            let reader = archive.reader();

            // Park a read of the first section at a blob read, after it loaded its view.
            let gated = gates.arm();
            let held = context.child("held").spawn({
                let reader = reader.clone();
                move |_| async move { reader.get(1).await }
            });
            gated.blocked.await.unwrap();

            // Count the parked read and a miss while the archive owns the counters.
            assert_eq!(reader.get(6).await.unwrap(), None);
            assert!(reader.has(1));
            let metrics = context.encode();
            assert!(has_metric_value(&metrics, "storage_gets_total", 2));
            assert!(has_metric_value(&metrics, "storage_has_total", 1));

            // Dropping the archive turns every new read into a miss.
            drop(archive);
            let metrics = context.encode();
            for name in ["storage_gets_total", "storage_has_total"] {
                assert_eq!(metric_samples(&metrics, name).count(), 0, "{name}");
            }
            for index in 0..6 {
                assert_eq!(reader.get(index).await.unwrap(), None);
                assert!(!reader.has(index));
            }

            // The parked read has no use for the second section. Its blobs can reopen.
            for partition in [&cfg.key_partition, &cfg.value_partition] {
                let (_, size) = context.open(partition, &4u64.to_be_bytes()).await.unwrap();
                assert!(size > 0);
            }

            // The parked read keeps its own section open, so the archive cannot reopen yet.
            let reopened =
                Archive::<_, _, FixedBytes<64>, i32>::init(context.child("early"), cfg.clone())
                    .await;
            assert!(matches!(
                reopened,
                Err(Error::Journal(JournalError::Runtime(
                    RError::BlobAlreadyOpen(_, _)
                )))
            ));

            // The parked read completes and releases the section.
            gated.release.send(()).unwrap();
            assert_eq!(held.await.unwrap().unwrap(), Some(1));

            // The archive reopens. The old reader stays closed and a new one sees every index.
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("late"), cfg)
                .await
                .expect("test archive must reopen");
            assert_eq!(reader.get(1).await.unwrap(), None);
            let reader = archive.reader();
            for index in 0..6 {
                assert_eq!(reader.get(index).await.unwrap(), Some(index as i32));
            }
        });
    }

    #[test_traced]
    fn test_reader_after_restart() {
        deterministic::Runner::default().start(|context| async move {
            // Retain three sections, one of them with a gap and an index stored twice.
            let cfg = test_config("restart", NZU64!(4), FourCap);
            let archive = Archive::init(context.child("first"), cfg.clone())
                .await
                .expect("test archive must open");
            let mut archive = fill(archive, (0..10).chain([13, 15])).await;
            archive = archive
                .put_multi(13, test_key("again"), &-13)
                .await
                .unwrap();
            archive = archive.prune(4).await.expect("prune must succeed");
            drop(archive.sync().await.unwrap());

            // A reader of the reopened archive sees every retained index before any sync.
            let archive = Archive::<_, _, FixedBytes<64>, i32>::init(context.child("second"), cfg)
                .await
                .expect("test archive must reopen");
            let reader = archive.reader();
            for index in 0..16u64 {
                let expected = matches!(index, 4..=9 | 13 | 15).then_some(index as i32);
                assert_eq!(reader.get(index).await.unwrap(), expected, "{index}");
                assert_eq!(reader.has(index), expected.is_some(), "{index}");
            }
        });
    }

    #[test_traced]
    fn test_positions_match_model() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Offsets arrive in order at first, then spread out, then fill in. Positions count
            // every step, so repeats of an offset keep its first position.
            let mut rng = context;
            let mut positions = storage::Positions::new();
            let mut model = BTreeMap::new();
            for step in 0..4_000u64 {
                let offset = match step {
                    0..=99 => step,
                    100..=199 => rng.random_range(0..100_000),
                    _ => rng.random_range(0..2_000),
                };
                let inserted = positions.insert(offset, step);
                assert_eq!(inserted, !model.contains_key(&offset));
                if inserted {
                    model.insert(offset, step);
                }
                assert_eq!(positions.len(), model.len() as u64);
                for probe in [offset, offset + 1, rng.random_range(0..100_000)] {
                    assert_eq!(positions.get(probe), model.get(&probe).copied(), "{probe}");
                }
            }
        });
    }

    #[test]
    fn test_positions_remove_spares_clones() {
        // Make chunk 0 the tail again after it was parked, so its parked copy is stale.
        let mut positions = storage::Positions::new();
        for (offset, position) in [(0, 10), (64, 11), (65, 12), (1, 13)] {
            assert!(positions.insert(offset, position));
        }
        let clone = positions.clone();

        // Remove from the tail and from a parked chunk. The clone keeps both.
        assert_eq!(positions.remove(0), 10);
        assert_eq!(positions.remove(64), 11);
        assert_eq!(positions.len(), 2);
        for (offset, expected) in [(0, None), (64, None), (65, Some(12)), (1, Some(13))] {
            assert_eq!(positions.get(offset), expected, "{offset}");
        }

        // Remove the rest, then store in the other chunk. No removed position comes back.
        assert_eq!(positions.remove(65), 12);
        assert_eq!(positions.remove(1), 13);
        assert_eq!(positions.len(), 0);
        assert!(positions.insert(66, 14));
        for (offset, expected) in [(0, None), (1, None), (64, None), (65, None), (66, Some(14))] {
            assert_eq!(positions.get(offset), expected, "{offset}");
        }
        assert_eq!(clone.len(), 4);
        for (offset, position) in [(0, 10), (64, 11), (65, 12), (1, 13)] {
            assert_eq!(clone.get(offset), Some(position), "{offset}");
        }
    }

    #[test_traced]
    fn test_positions_clone_is_frozen() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Clone after every few inserts, in order at first and then spread over many chunks.
            let mut rng = context;
            let mut positions = storage::Positions::new();
            let mut model = BTreeMap::new();
            let mut clones = Vec::new();
            for step in 0..2_000u64 {
                let offset = match step {
                    0..=499 => step,
                    _ => rng.random_range(0..10_000),
                };
                let first = *model.entry(offset).or_insert(step);
                assert_eq!(positions.insert(offset, step), first == step);
                if step % 7 == 0 {
                    clones.push((positions.clone(), step, model.len()));
                }
            }

            // A position is the step of its first insertion. An earlier clone
            // must still report that offset as absent.
            for (clone, step, len) in clones {
                assert_eq!(clone.len(), len as u64);
                for (&offset, &first) in &model {
                    assert_eq!(
                        clone.get(offset),
                        (first <= step).then_some(first),
                        "{offset}"
                    );
                }
            }
        });
    }

    #[test_traced]
    fn test_out_of_order_section() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // One wide section whose puts arrive in order, then with gaps, out of order, far
            // apart, and as duplicates.
            let cfg = test_config("test", NZU64!(1 << 20), FourCap);
            let mut archive = Archive::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize archive");
            let indices = [0u64, 1, 2, 10, 5_000, 3, 7, 4];
            for index in indices {
                archive = archive
                    .put(index, test_key(&format!("k{index}")), &(index as i32))
                    .await
                    .expect("Failed to put data");
            }
            archive = archive
                .put_multi(7, test_key("k7-dup"), &70)
                .await
                .expect("Failed to put_multi");
            archive = archive
                .put(6, test_key("k6"), &6)
                .await
                .expect("Failed to put data");

            let check = |archive: Archive<_, _, _, i32>| async move {
                for index in indices.into_iter().chain([6]) {
                    assert_eq!(
                        archive.get(Identifier::Index(index)).await.unwrap(),
                        Some(index as i32),
                        "{index}"
                    );
                    assert_eq!(
                        archive
                            .get(Identifier::Key(&test_key(&format!("k{index}"))))
                            .await
                            .unwrap(),
                        Some(index as i32),
                        "{index}"
                    );
                }
                for index in [5, 8, 9, 11, 4_999, 5_001] {
                    assert_eq!(archive.get(Identifier::Index(index)).await.unwrap(), None);
                    assert!(!archive.has(Identifier::Index(index)).await.unwrap());
                }
                assert_eq!(archive.get_all(7).await.unwrap(), Some(vec![7, 70]));
                assert!(archive.has_at(7, &test_key("k7-dup")).await.unwrap());
                assert!(!archive.has_at(7, &test_key("k6")).await.unwrap());
                assert!(!archive.has_at(8, &test_key("k7")).await.unwrap());
                assert_eq!(archive.next_gap(0), (Some(4), Some(6)));
                assert_eq!(archive.next_gap(6), (Some(7), Some(10)));
                archive
            };
            let archive = check(archive).await;
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 9));
            assert!(has_metric_value(&buffer, "keys_tracked", 10));

            // The same view is rebuilt from the journal.
            archive.sync().await.expect("Failed to sync archive");
            let archive = Archive::init(context.child("reopened"), cfg)
                .await
                .expect("Failed to initialize archive");
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "reopened_items_tracked", 9));
            assert!(has_metric_value(&buffer, "reopened_keys_tracked", 10));
            check(archive).await;
        });
    }

    #[test_traced]
    fn test_init_rejects_changed_items_per_section() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Records written with one section size land in sections another size never selects.
            let mut archive = Archive::init(
                context.child("storage"),
                test_config("test", NZU64!(16), FourCap),
            )
            .await
            .expect("Failed to initialize archive");
            for index in 0..40u64 {
                archive = archive
                    .put(index, test_key(&format!("k{index}")), &(index as i32))
                    .await
                    .expect("Failed to put data");
            }
            archive.sync().await.expect("Failed to sync archive");

            let result = Archive::<_, _, FixedBytes<64>, i32>::init(
                context.child("reopened"),
                test_config("test", NZU64!(32), FourCap),
            )
            .await;
            assert!(matches!(result, Err(Error::RecordCorrupted)));
        });
    }

    const DESTROY_SECTIONS: u64 = 3;
    const DESTROY_SECTION_ITEMS: u64 = 4;

    type DestroyContext = MutationFaultContext<deterministic::Context>;
    type DestroyArchive = Archive<FourCap, DestroyContext, FixedBytes<64>, i32>;

    fn destroy_config() -> Config<FourCap, (), i32> {
        test_config("destroy", NZU64!(DESTROY_SECTION_ITEMS), FourCap)
    }

    /// The indices [seed_for_destroy] stores: every index of each section but its last.
    fn seeded_indices() -> impl Iterator<Item = u64> {
        (0..DESTROY_SECTIONS * DESTROY_SECTION_ITEMS)
            .filter(|index| index % DESTROY_SECTION_ITEMS != DESTROY_SECTION_ITEMS - 1)
    }

    /// Fill and sync [DESTROY_SECTIONS] sections, returning the open archive once a marker covers
    /// every record.
    async fn seed_for_destroy(context: &DestroyContext) -> DestroyArchive {
        let cfg = destroy_config();
        let mut archive = Archive::init(context.child("seed"), cfg.clone())
            .await
            .unwrap();
        for index in seeded_indices() {
            archive = archive
                .put(index, test_key(&index.to_string()), &(index as i32))
                .await
                .unwrap();
        }
        archive = archive.sync().await.unwrap();

        // A sync with no new data publishes the marker that trails the last section.
        drop(archive.sync().await.unwrap());

        // An open trusts the records below a marker, so markers left beside removed journals
        // would fail it.
        let markers = Metadata::<_, U64, u64>::init(
            context.child("markers"),
            metadata::Config {
                partition: cfg.metadata_partition.clone(),
                codec_config: (),
            },
        )
        .await
        .unwrap();
        let floors: BTreeMap<u64, u64> = markers
            .keys()
            .map(|section| (u64::from(section), *markers.get(section).unwrap()))
            .collect();
        assert_eq!(
            floors,
            (0..DESTROY_SECTIONS)
                .map(|section| (section * DESTROY_SECTION_ITEMS, DESTROY_SECTION_ITEMS - 1))
                .collect()
        );
        drop(markers);

        Archive::init(context.child("seeded"), cfg).await.unwrap()
    }

    /// Returns the seeded indices the archive holds, requiring index and key lookups to agree.
    async fn retained_indices(archive: &DestroyArchive) -> Vec<u64> {
        let mut retained = Vec::new();
        for index in seeded_indices() {
            let by_index = archive.get(Identifier::Index(index)).await.unwrap();
            assert!(by_index.is_none_or(|value| value == index as i32));
            assert_eq!(
                archive
                    .get(Identifier::Key(&test_key(&index.to_string())))
                    .await
                    .unwrap(),
                by_index
            );
            if by_index.is_some() {
                retained.push(index);
            }
        }
        retained
    }

    /// Reopen the archive an interrupted destroy left behind and return the seeded indices it
    /// retains.
    ///
    /// A second open must observe what the first did, writes to the oldest section and to a new
    /// one must survive a reopen, and a retried destroy must remove every partition.
    async fn reopen_and_retire(context: &DestroyContext, scenario: &str) -> Vec<u64> {
        let cfg = destroy_config();
        let archive = DestroyArchive::init(context.child("first"), cfg.clone())
            .await
            .unwrap_or_else(|err| panic!("{scenario}: {err}"));
        let retained = retained_indices(&archive).await;
        drop(archive);
        let mut archive = DestroyArchive::init(context.child("second"), cfg.clone())
            .await
            .unwrap_or_else(|err| panic!("{scenario}: {err}"));
        assert_eq!(retained_indices(&archive).await, retained, "{scenario}");

        // Neither index was seeded, so both puts store a record.
        let written = [
            DESTROY_SECTION_ITEMS - 1,
            DESTROY_SECTIONS * DESTROY_SECTION_ITEMS,
        ];
        for index in written {
            archive = archive
                .put(index, test_key(&index.to_string()), &(index as i32))
                .await
                .unwrap();
        }
        drop(archive.sync().await.unwrap());
        let archive = DestroyArchive::init(context.child("third"), cfg.clone())
            .await
            .unwrap_or_else(|err| panic!("{scenario}: {err}"));
        for index in written {
            assert_eq!(
                archive.get(Identifier::Index(index)).await.unwrap(),
                Some(index as i32),
                "{scenario}"
            );
        }
        assert_eq!(retained_indices(&archive).await, retained, "{scenario}");

        archive.destroy().await.unwrap();
        for partition in [
            &cfg.metadata_partition,
            &cfg.key_partition,
            &cfg.value_partition,
        ] {
            assert!(
                matches!(
                    context.scan(partition).await,
                    Err(RError::PartitionMissing(_))
                ),
                "{scenario}"
            );
        }
        retained
    }

    /// A destroy stopped before any one of its mutations leaves an archive that reopens and that
    /// a retried destroy removes, whether or not pending storage mutations land in call order.
    #[rstest::rstest]
    #[case::in_call_order(false)]
    #[case::reordered(true)]
    #[test_traced]
    fn test_interrupted_destroy_reopens(#[case] reorder: bool) {
        // Stop the destroy before its first mutation, then its second, and so on until one
        // destroy completes.
        let mut interrupted = 0;
        loop {
            let faults = MutationFaults::default();
            let (destroyed, checkpoint) = deterministic::Runner::default().start_and_recover({
                let faults = faults.clone();
                |context| async move {
                    context.storage().set_reorder_rate(if reorder {
                        probability!(0.75)
                    } else {
                        probability!(0.0)
                    });
                    let context = MutationFaultContext {
                        inner: context,
                        faults: faults.clone(),
                    };
                    let archive = seed_for_destroy(&context).await;
                    faults.allow(interrupted);
                    archive.destroy().await.is_ok()
                }
            });
            let stopped = faults.failed();
            let scenario = format!("stopped after {interrupted} mutations");
            assert_eq!(destroyed, !stopped, "{scenario}");

            deterministic::Runner::from(checkpoint).start(|context| async move {
                let context = MutationFaultContext {
                    inner: context,
                    faults: MutationFaults::default(),
                };
                let retained = reopen_and_retire(&context, &scenario).await;

                // Nothing is removed before the first mutation, and nothing survives a completed
                // destroy.
                if interrupted == 0 {
                    assert_eq!(retained, seeded_indices().collect::<Vec<_>>());
                }
                if destroyed {
                    assert!(retained.is_empty(), "{scenario}: {retained:?}");
                }
            });
            if !stopped {
                break;
            }
            interrupted += 1;
        }

        // Destroy removes the markers and every section of both journals, so it can stop at
        // least once per section of each.
        assert!(interrupted > 2 * DESTROY_SECTIONS, "{interrupted}");
    }

    /// With its markers gone, an archive reopens holding exactly the sections whose key and
    /// value blobs both survive. Destroy removes the markers and then the two journals
    /// concurrently, so a crash can leave each journal without some of its sections, in any
    /// pairing.
    #[rstest::rstest]
    #[case::in_call_order(false)]
    #[case::reordered(true)]
    #[test_traced]
    fn test_destroy_interrupted_inside_journals_reopens(#[case] reorder: bool) {
        // Bit k of a mask removes the k-th section of a journal. EVERYTHING also removes the
        // journal's partition.
        const EVERYTHING: u8 = 1 << DESTROY_SECTIONS;
        let removed = |mask: u8| if mask == EVERYTHING { u8::MAX } else { mask };
        for key_mask in 0..=EVERYTHING {
            for value_mask in 0..=EVERYTHING {
                deterministic::Runner::default().start(|context| async move {
                    context.storage().set_reorder_rate(if reorder {
                        probability!(0.75)
                    } else {
                        probability!(0.0)
                    });
                    let context = MutationFaultContext {
                        inner: context,
                        faults: MutationFaults::default(),
                    };
                    let cfg = destroy_config();
                    drop(seed_for_destroy(&context).await);

                    // The markers and their partition are gone before either journal is touched.
                    context.remove(&cfg.metadata_partition, None).await.unwrap();

                    // Leave each journal with the sections its mask spares. Each section is one
                    // blob, named for its first index.
                    for (partition, mask) in [
                        (&cfg.key_partition, key_mask),
                        (&cfg.value_partition, value_mask),
                    ] {
                        let mut names = context.scan(partition).await.unwrap();
                        names.sort();
                        assert_eq!(
                            names,
                            (0..DESTROY_SECTIONS)
                                .map(|section| {
                                    (section * DESTROY_SECTION_ITEMS).to_be_bytes().to_vec()
                                })
                                .collect::<Vec<_>>()
                        );
                        for (position, name) in names.iter().enumerate() {
                            if removed(mask) & (1 << position) != 0 {
                                context.remove(partition, Some(name)).await.unwrap();
                            }
                        }
                        if mask == EVERYTHING {
                            context.remove(partition, None).await.unwrap();
                        }
                    }

                    let gone = removed(key_mask) | removed(value_mask);
                    let expected: Vec<u64> = seeded_indices()
                        .filter(|index| gone & (1 << (index / DESTROY_SECTION_ITEMS)) == 0)
                        .collect();
                    let scenario =
                        format!("key mask {key_mask:#06b}, value mask {value_mask:#06b}");
                    assert_eq!(
                        reopen_and_retire(&context, &scenario).await,
                        expected,
                        "{scenario}"
                    );
                });
            }
        }
    }
}
