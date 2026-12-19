//! A persistent index that maps sparse indices to [commonware_utils::Array]s.
//!
//! [Ordinal] is a collection of [commonware_runtime::Blob]s containing ordered records of fixed size.
//! Because records are fixed size, file position corresponds directly to index. Unlike
//! [crate::journal::contiguous::fixed::Journal], [Ordinal] supports out-of-order insertion.
//!
//! # Design
//!
//! [Ordinal] is a collection of [commonware_runtime::Blob]s where:
//! - Each record: `[V][crc32(V)]` where V is an [commonware_utils::Array]
//! - Index N is at file offset: `N * RECORD_SIZE`
//! - A [crate::rmap::RMap] tracks which indices have been written (and which are missing)
//! - A record is written once: [Ordinal::put] ignores an index that already holds one
//!
//! # File Organization
//!
//! Records are grouped into blobs to avoid having too many files:
//!
//! ```text
//! Blob 0: indices 0-999
//! Blob 1: indices 1000-1999
//! ...
//! ```
//!
//! # Format
//!
//! [Ordinal] stores values in the following format:
//!
//! ```text
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+
//! | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |10 |11 |12 |
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+
//! |          Value (Fixed Size)       |     CRC32     |
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+
//! ```
//!
//! # Performance Characteristics
//!
//! - **Writes**: O(1) - direct offset calculation
//! - **Reads**: O(1) - direct offset calculation
//! - **Has**: O(1) - in-memory lookup (via [crate::rmap::RMap])
//! - **Next Gap**: O(log n) - in-memory range query (via [crate::rmap::RMap])
//! - **Recovery**: O(n) over committed records when bits are provided (`None` resets the store)
//!
//! # Atomicity
//!
//! [Ordinal] eagerly writes all new data to [commonware_runtime::Blob]s. New data, however, is not
//! synced until [Ordinal::sync] is called. As a result, data is not guaranteed to be atomically
//! persisted (i.e. shutdown before [Ordinal::sync] may lead to some writes being lost).
//!
//! _If you want atomicity for sparse writes, pair [commonware_utils::bitmap::BitMap] and
//! [crate::metadata::Metadata] with [Ordinal] (use bits to indicate which items have been atomically
//! written)._
//!
//! # Recovery
//!
//! To recover existing data, pass `Some(bits)` to [Ordinal::init]. The bits identify which records
//! were durably committed by the caller and rebuild the in-memory [crate::rmap::RMap] without
//! re-reading the records they mark (a damaged marked record surfaces at [Ordinal::get]). Records in
//! sections listed with no bitmap are instead validated using their CRC32, and such a section must
//! hold exactly `items_per_blob` records. Stored sections omitted from `bits`, or whose bitmap
//! marks no record, are removed without being opened. Stored records whose bits are unset are
//! cleared before replay. Records missing from stored sections, and CRC-invalid records in sections
//! listed with no bitmap, fail initialization. Passing `Some(BTreeMap::new())` or `None` removes
//! all stored sections and starts empty.
//!
//! # Example
//!
//! ```rust
//! use commonware_runtime::{Spawner, Runner, deterministic};
//! use commonware_storage::ordinal::{Ordinal, Config};
//! use commonware_utils::{sequence::FixedBytes, NZUsize, NZU64};
//!
//! let executor = deterministic::Runner::default();
//! executor.start(|context| async move {
//!     // Create a store for 32-byte values
//!     let cfg = Config {
//!         partition: "ordinal-store".into(),
//!         items_per_blob: NZU64!(10000),
//!         write_buffer: NZUsize!(4096),
//!         replay_buffer: NZUsize!(1024 * 1024),
//!     };
//!     let mut store = Ordinal::<_, FixedBytes<32>>::init(context, cfg, None).await.unwrap();
//!
//!     // Put values at specific indices
//!     let value1 = FixedBytes::new([1u8; 32]);
//!     let value2 = FixedBytes::new([2u8; 32]);
//!     store = store.put(0, value1).await.unwrap();
//!     store = store.put(5, value2).await.unwrap();
//!
//!     // Sync to disk
//!     store = store.sync().await.unwrap();
//!
//!     // Check for gaps
//!     let (current_end, next_start) = store.next_gap(0);
//!     assert_eq!(current_end, Some(0));
//!     assert_eq!(next_start, Some(5));
//!
//!     // Sync the store
//!     store.sync().await.unwrap();
//! });
//! ```

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;
mod storage;

use std::num::{NonZeroU64, NonZeroUsize};
pub use storage::Ordinal;
pub(crate) use storage::Reader;
use thiserror::Error;

/// Errors that can occur when interacting with the [Ordinal].
#[derive(Debug, Error)]
pub enum Error {
    #[error("runtime error: {0}")]
    Runtime(#[from] commonware_runtime::Error),
    #[error("invalid blob name: {0}")]
    InvalidBlobName(String),
    #[error("invalid record: {0}")]
    InvalidRecord(u64),
    #[error("missing record at {0}")]
    MissingRecord(u64),
}

impl Error {
    /// Returns whether the runtime closed the resource or aborted the wait before the operation
    /// finished. The outcome of the operation is unknown.
    pub const fn is_closed_or_aborted(&self) -> bool {
        matches!(self, Self::Runtime(err) if err.is_closed_or_aborted())
    }
}

/// Configuration for [Ordinal] storage.
#[derive(Clone)]
pub struct Config {
    /// The [commonware_runtime::Storage] partition to use for storing the index.
    pub partition: String,

    /// The maximum number of items to store in each index blob.
    pub items_per_blob: NonZeroU64,

    /// The size of the write buffer to use when writing to the index.
    pub write_buffer: NonZeroUsize,

    /// The size of the read buffer to use on restart.
    pub replay_buffer: NonZeroUsize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::bits_for_indices;
    use commonware_codec::{Buf, FixedSize, Read, ReadExt, Write};
    use commonware_cryptography_crc::Crc32;
    use commonware_formatting::hex;
    use commonware_macros::{test_group, test_traced};
    use commonware_runtime::{
        Blob, BufMut, Metrics as _, ReadOptions, Runner, Storage, Supervisor as _, WriteOptions,
        deterministic,
        mocks::{
            DelayedSyncContext, PendingSyncs, RecordingContext, SyncFaultContext,
            drive_pending_syncs,
        },
    };
    use commonware_utils::{NZU64, NZUsize, bitmap::BitMap, sequence::FixedBytes};
    use rand::Rng;
    use std::{collections::BTreeMap, num::NonZeroUsize};

    const DEFAULT_ITEMS_PER_BLOB: u64 = 1000;
    const DEFAULT_WRITE_BUFFER: usize = 4096;
    const DEFAULT_REPLAY_BUFFER: usize = 1024 * 1024;

    #[test_traced]
    fn test_put_get() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the store
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            let value = FixedBytes::new([42u8; 32]);

            // Check index doesn't exist
            assert!(!store.has(0));

            // Put the value at index 0
            store = store
                .put(0, value.clone())
                .await
                .expect("Failed to put data");

            // Check index exists
            assert!(store.has(0));

            // Get the value back (before sync)
            let retrieved = store
                .get(0)
                .await
                .expect("Failed to get data")
                .expect("Data not found");
            assert_eq!(retrieved, value);

            // Force a sync
            store = store.sync().await.expect("Failed to sync data");

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("gets_total 1"), "{}", buffer);
            assert!(buffer.contains("puts_total 1"), "{}", buffer);
            assert!(buffer.contains("has_total 2"), "{}", buffer);
            assert!(buffer.contains("syncs_total 1"), "{}", buffer);
            assert!(buffer.contains("pruned_total 0"), "{}", buffer);

            // Get the value back (after sync)
            let retrieved = store
                .get(0)
                .await
                .expect("Failed to get data")
                .expect("Data not found");
            assert_eq!(retrieved, value);
        });
    }

    #[test_traced]
    fn test_put_existing_index_is_ignored() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                    .await
                    .unwrap();
            let first = FixedBytes::new([1u8; 32]);
            store = store.put(7, first.clone()).await.unwrap();

            // A later put to the index is ignored, whether or not the first is synced.
            store = store.put(7, FixedBytes::new([2u8; 32])).await.unwrap();
            assert_eq!(store.get(7).await.unwrap(), Some(first.clone()));
            store = store.sync().await.unwrap();
            store = store.put(7, FixedBytes::new([3u8; 32])).await.unwrap();
            assert_eq!(store.get(7).await.unwrap(), Some(first.clone()));
            drop(store.sync().await.unwrap());

            // The stored record is the first one.
            let mut committed = BitMap::zeroes(DEFAULT_ITEMS_PER_BLOB);
            committed.set(7, true);
            let committed = Some(committed);
            let store = Ordinal::<_, FixedBytes<32>>::init(
                context.child("second"),
                cfg,
                Some(BTreeMap::from([(0, &committed)])),
            )
            .await
            .unwrap();
            assert_eq!(store.get(7).await.unwrap(), Some(first));
        });
    }

    #[test_traced]
    fn test_sync_does_not_report_success_while_flush_fails() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            store = store
                .put(0, FixedBytes::new([42u8; 32]))
                .await
                .expect("Failed to put data");

            // Force flush failure by removing the underlying blob before sync.
            let section = 0u64.to_be_bytes();
            context
                .remove(&cfg.partition, Some(&section))
                .await
                .expect("Failed to remove blob");

            // Sync must observe the durability failure.
            assert!(store.sync().await.is_err(), "sync unexpectedly succeeded");
        });
    }

    #[test_traced]
    fn test_multiple_indices() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the store
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert multiple values at different indices
            let indices = vec![
                (0u64, FixedBytes::new([0u8; 32])),
                (5u64, FixedBytes::new([5u8; 32])),
                (10u64, FixedBytes::new([10u8; 32])),
                (100u64, FixedBytes::new([100u8; 32])),
                (1000u64, FixedBytes::new([200u8; 32])), // Different blob
            ];

            for (index, value) in &indices {
                store = store
                    .put(*index, value.clone())
                    .await
                    .expect("Failed to put data");
            }

            // Sync to disk
            store = store.sync().await.expect("Failed to sync");

            // Retrieve all values and verify
            for (index, value) in &indices {
                let retrieved = store
                    .get(*index)
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, value);
            }
        });
    }

    #[test_traced]
    fn test_sparse_indices() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the store
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100), // Smaller blobs for testing
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert sparse values
            let indices = vec![
                (0u64, FixedBytes::new([0u8; 32])),
                (99u64, FixedBytes::new([99u8; 32])), // End of first blob
                (100u64, FixedBytes::new([100u8; 32])), // Start of second blob
                (500u64, FixedBytes::new([200u8; 32])), // Start of sixth blob
            ];

            for (index, value) in &indices {
                store = store
                    .put(*index, value.clone())
                    .await
                    .expect("Failed to put data");
            }

            // Check that intermediate indices don't exist
            assert!(!store.has(1));
            assert!(!store.has(50));
            assert!(!store.has(101));
            assert!(!store.has(499));

            // Sync and verify
            store = store.sync().await.expect("Failed to sync");

            for (index, value) in &indices {
                let retrieved = store
                    .get(*index)
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, value);
            }
        });
    }

    #[test_traced]
    fn test_next_gap() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the store
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert values with gaps
            store = store.put(1, FixedBytes::new([1u8; 32])).await.unwrap();
            store = store.put(10, FixedBytes::new([10u8; 32])).await.unwrap();
            store = store.put(11, FixedBytes::new([11u8; 32])).await.unwrap();
            store = store.put(14, FixedBytes::new([14u8; 32])).await.unwrap();

            // Check gaps
            let (current_end, start_next) = store.next_gap(0);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(1));

            let (current_end, start_next) = store.next_gap(1);
            assert_eq!(current_end, Some(1));
            assert_eq!(start_next, Some(10));

            let (current_end, start_next) = store.next_gap(10);
            assert_eq!(current_end, Some(11));
            assert_eq!(start_next, Some(14));

            let (current_end, start_next) = store.next_gap(11);
            assert_eq!(current_end, Some(11));
            assert_eq!(start_next, Some(14));

            let (current_end, start_next) = store.next_gap(12);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(14));

            let (current_end, start_next) = store.next_gap(14);
            assert_eq!(current_end, Some(14));
            assert!(start_next.is_none());
        });
    }

    #[test_traced]
    fn test_missing_items() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the store
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Test 1: Empty store - should return no items
            assert_eq!(store.missing_items(0, 5), Vec::<u64>::new());
            assert_eq!(store.missing_items(100, 10), Vec::<u64>::new());

            // Test 2: Insert values with gaps
            store = store.put(1, FixedBytes::new([1u8; 32])).await.unwrap();
            store = store.put(2, FixedBytes::new([2u8; 32])).await.unwrap();
            store = store.put(5, FixedBytes::new([5u8; 32])).await.unwrap();
            store = store.put(6, FixedBytes::new([6u8; 32])).await.unwrap();
            store = store.put(10, FixedBytes::new([10u8; 32])).await.unwrap();

            // Test 3: Find missing items from the beginning
            assert_eq!(store.missing_items(0, 5), vec![0, 3, 4, 7, 8]);
            assert_eq!(store.missing_items(0, 6), vec![0, 3, 4, 7, 8, 9]);
            assert_eq!(store.missing_items(0, 7), vec![0, 3, 4, 7, 8, 9]);

            // Test 4: Find missing items from within a gap
            assert_eq!(store.missing_items(3, 3), vec![3, 4, 7]);
            assert_eq!(store.missing_items(4, 2), vec![4, 7]);

            // Test 5: Find missing items from within a range
            assert_eq!(store.missing_items(1, 3), vec![3, 4, 7]);
            assert_eq!(store.missing_items(2, 4), vec![3, 4, 7, 8]);
            assert_eq!(store.missing_items(5, 2), vec![7, 8]);

            // Test 6: Find missing items after the last range (no more gaps)
            assert_eq!(store.missing_items(11, 5), Vec::<u64>::new());
            assert_eq!(store.missing_items(100, 10), Vec::<u64>::new());

            // Test 7: Large gap scenario
            store = store.put(1000, FixedBytes::new([100u8; 32])).await.unwrap();

            // Gap between 10 and 1000
            let items = store.missing_items(11, 10);
            assert_eq!(items, vec![11, 12, 13, 14, 15, 16, 17, 18, 19, 20]);

            // Request more items than available in gap
            let items = store.missing_items(990, 15);
            assert_eq!(
                items,
                vec![990, 991, 992, 993, 994, 995, 996, 997, 998, 999]
            );

            // Test 8: After syncing (data should remain consistent)
            store = store.sync().await.unwrap();
            assert_eq!(store.missing_items(0, 5), vec![0, 3, 4, 7, 8]);
            assert_eq!(store.missing_items(3, 3), vec![3, 4, 7]);

            // Test 9: Cross-blob boundary scenario
            store = store.put(9999, FixedBytes::new([99u8; 32])).await.unwrap();
            store = store
                .put(10001, FixedBytes::new([101u8; 32]))
                .await
                .unwrap();

            // Find missing items across blob boundary (10000 is the boundary)
            let items = store.missing_items(9998, 5);
            assert_eq!(items, vec![9998, 10000]);
        });
    }

    #[test_traced]
    fn test_restart() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Insert data and close
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                let values = vec![
                    (0u64, FixedBytes::new([0u8; 32])),
                    (100u64, FixedBytes::new([100u8; 32])),
                    (1000u64, FixedBytes::new([200u8; 32])),
                ];

                for (index, value) in &values {
                    store = store
                        .put(*index, value.clone())
                        .await
                        .expect("Failed to put data");
                }

                store.sync().await.expect("Failed to sync store");
            }

            // Reopen with bits and verify committed data persisted
            {
                let mut bits0 = BitMap::zeroes(DEFAULT_ITEMS_PER_BLOB);
                bits0.set(0, true);
                bits0.set(100, true);
                let mut bits1 = BitMap::zeroes(DEFAULT_ITEMS_PER_BLOB);
                bits1.set(0, true);
                let bits0 = Some(bits0);
                let bits1 = Some(bits1);
                let mut bits = BTreeMap::new();
                bits.insert(0, &bits0);
                bits.insert(1, &bits1);
                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(bits),
                )
                .await
                .expect("Failed to initialize store");

                let values = vec![
                    (0u64, FixedBytes::new([0u8; 32])),
                    (100u64, FixedBytes::new([100u8; 32])),
                    (1000u64, FixedBytes::new([200u8; 32])),
                ];

                for (index, value) in &values {
                    let retrieved = store
                        .get(*index)
                        .await
                        .expect("Failed to get data")
                        .expect("Data not found");
                    assert_eq!(&retrieved, value);
                }

                // Check gaps are preserved
                let (current_end, start_next) = store.next_gap(0);
                assert_eq!(current_end, Some(0));
                assert_eq!(start_next, Some(100));
            }
        });
    }

    #[test_traced]
    fn test_invalid_record() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                store = store
                    .put(0, FixedBytes::new([42u8; 32]))
                    .await
                    .expect("Failed to put data");
                store.sync().await.expect("Failed to sync store");
            }

            // Corrupt the data
            {
                let (blob, _) = context
                    .open("test-ordinal", &0u64.to_be_bytes())
                    .await
                    .unwrap();
                // Corrupt the CRC by changing a byte
                blob.write_at(32, vec![0xFF], WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reopen without bits, deleting the stored corrupted data before replay.
            {
                let store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("second"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                let result = store.get(0).await.unwrap();
                assert!(result.is_none());

                assert!(!store.has(0));
            }
        });
    }

    #[test_traced]
    fn test_get_nonexistent() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the store
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Attempt to get an index that doesn't exist
            let retrieved = store.get(999).await.expect("Failed to get data");
            assert!(retrieved.is_none());

            // Check has returns false
            assert!(!store.has(999));
        });
    }

    #[test_traced]
    fn test_destroy() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                store = store
                    .put(0, FixedBytes::new([0u8; 32]))
                    .await
                    .expect("Failed to put data");
                store = store
                    .put(1000, FixedBytes::new([100u8; 32]))
                    .await
                    .expect("Failed to put data");

                // Destroy the store
                store.destroy().await.expect("Failed to destroy store");
            }

            // Try to create a new store - it should be empty
            {
                let store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("second"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Should not find any data
                assert!(store.get(0).await.unwrap().is_none());
                assert!(store.get(1000).await.unwrap().is_none());
                assert!(!store.has(0));
                assert!(!store.has(1000));
            }
        });
    }

    #[test_traced]
    fn test_partial_record_write() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                store = store
                    .put(0, FixedBytes::new([42u8; 32]))
                    .await
                    .expect("Failed to put data");
                store = store
                    .put(1, FixedBytes::new([43u8; 32]))
                    .await
                    .expect("Failed to put data");
                store.sync().await.expect("Failed to sync store");
            }

            // Corrupt by writing partial record (only value, no CRC)
            {
                let (blob, _) = context
                    .open("test-ordinal", &0u64.to_be_bytes())
                    .await
                    .unwrap();
                // Overwrite second record with partial data (32 bytes instead of 36)
                blob.write_at(36, vec![0xFF; 32], WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reopen without bits and verify uncheckpointed data is deleted.
            {
                let store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("second"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                assert!(!store.has(0));
                assert!(!store.has(1));

                // Store should still be functional
                let store = store.put(1, FixedBytes::new([44u8; 32])).await.unwrap();
                assert_eq!(
                    store.get(1).await.unwrap().unwrap(),
                    FixedBytes::new([44u8; 32])
                );
            }
        });
    }

    #[test_traced]
    fn test_corrupted_value() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                store = store
                    .put(0, FixedBytes::new([42u8; 32]))
                    .await
                    .expect("Failed to put data");
                store = store
                    .put(1, FixedBytes::new([43u8; 32]))
                    .await
                    .expect("Failed to put data");
                store.sync().await.expect("Failed to sync store");
            }

            // Corrupt the value portion of a record
            {
                let (blob, _) = context
                    .open("test-ordinal", &0u64.to_be_bytes())
                    .await
                    .unwrap();
                // Corrupt some bytes in the value of the first record
                blob.write_at(10, hex!("0xFFFFFFFF").to_vec(), WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reopen without bits and verify uncheckpointed data is deleted.
            {
                let store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("second"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                assert!(!store.has(0));
                assert!(!store.has(1));
            }
        });
    }

    #[test_traced]
    fn test_crc_corruptions() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(10), // Small blob size for testing
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data across multiple blobs
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Add values across 2 blobs
                store = store.put(0, FixedBytes::new([0u8; 32])).await.unwrap();
                store = store.put(5, FixedBytes::new([5u8; 32])).await.unwrap();
                store = store.put(10, FixedBytes::new([10u8; 32])).await.unwrap();
                store = store.put(15, FixedBytes::new([15u8; 32])).await.unwrap();
                store.sync().await.expect("Failed to sync store");
            }

            // Corrupt CRCs in different blobs
            {
                // Corrupt CRC in first blob
                let (blob, _) = context
                    .open("test-ordinal", &0u64.to_be_bytes())
                    .await
                    .unwrap();
                blob.write_at(32, vec![0xFF], WriteOptions::SYNC)
                    .await
                    .unwrap(); // Corrupt CRC of index 0

                // Corrupt value in second blob (which will invalidate CRC)
                let (blob, _) = context
                    .open("test-ordinal", &1u64.to_be_bytes())
                    .await
                    .unwrap();
                blob.write_at(5, vec![0xFF; 4], WriteOptions::SYNC)
                    .await
                    .unwrap(); // Corrupt value of index 10
            }

            // Reopen without bits and verify uncheckpointed data is deleted.
            {
                let store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("second"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                assert!(!store.has(0));
                assert!(!store.has(5));
                assert!(!store.has(10));
                assert!(!store.has(15));
            }
        });
    }

    #[test_traced]
    fn test_extra_bytes_in_blob() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                store = store
                    .put(0, FixedBytes::new([42u8; 32]))
                    .await
                    .expect("Failed to put data");
                store = store
                    .put(1, FixedBytes::new([43u8; 32]))
                    .await
                    .expect("Failed to put data");
                store.sync().await.expect("Failed to sync store");
            }

            // Add extra bytes at the end of blob
            {
                let (blob, size) = context
                    .open("test-ordinal", &0u64.to_be_bytes())
                    .await
                    .unwrap();
                // Add garbage data that forms a complete but invalid record
                // This avoids partial record issues
                let mut garbage = vec![0xFF; 32]; // Invalid value
                let invalid_crc = 0xDEADBEEFu32;
                garbage.extend_from_slice(&invalid_crc.to_be_bytes());
                assert_eq!(garbage.len(), 36); // Full record size
                blob.write_at(size, garbage, WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reopen without bits and verify uncheckpointed data is deleted.
            {
                let store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("second"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                assert!(!store.has(0));
                assert!(!store.has(1));

                // Store should still be functional
                let store = store.put(2, FixedBytes::new([44u8; 32])).await.unwrap();
                assert_eq!(
                    store.get(2).await.unwrap().unwrap(),
                    FixedBytes::new([44u8; 32])
                );
            }
        });
    }

    #[test_traced]
    fn test_zero_filled_records() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create blob with zero-filled space
            {
                let (blob, _) = context
                    .open("test-ordinal", &0u64.to_be_bytes())
                    .await
                    .unwrap();

                // Write zeros for several record positions
                let zeros = vec![0u8; 36 * 5]; // 5 records worth of zeros
                blob.write_at(0, zeros, WriteOptions::SYNC).await.unwrap();

                // Write a valid record after the zeros
                let mut valid_record = vec![44u8; 32];
                let crc = Crc32::checksum(&valid_record);
                valid_record.extend_from_slice(&crc.to_be_bytes());
                blob.write_at(36 * 5, valid_record, WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Initialize with bits and verify it handles zero-filled records
            {
                let mut section = BitMap::zeroes(DEFAULT_ITEMS_PER_BLOB);
                section.set(5, true);
                let section = Some(section);
                let mut bits = BTreeMap::new();
                bits.insert(0, &section);
                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("storage"),
                    cfg.clone(),
                    Some(bits),
                )
                .await
                .expect("Failed to initialize store");

                // Zero-filled positions should not be considered valid
                for i in 0..5 {
                    assert!(!store.has(i));
                }

                // The valid record should be found
                assert!(store.has(5));
                assert_eq!(
                    store.get(5).await.unwrap().unwrap(),
                    FixedBytes::new([44u8; 32])
                );
            }
        });
    }

    fn test_operations_and_restart(num_values: usize) -> String {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100), // Smaller blobs to test multiple blob handling
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Initialize the store
            let mut store =
                Ordinal::<_, FixedBytes<128>>::init(context.child("first"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Generate and insert random values at various indices
            let mut values = Vec::new();
            let mut rng_index = 0u64;

            for _ in 0..num_values {
                // Generate a pseudo-random index (sparse to test gaps)
                let mut index_bytes = [0u8; 8];
                context.fill_bytes(&mut index_bytes);
                let index_offset = u64::from_be_bytes(index_bytes) % 1000;
                let index = rng_index + index_offset;
                rng_index = index + 1;

                // Generate random value
                let mut value = [0u8; 128];
                context.fill_bytes(&mut value);
                let value = FixedBytes::<128>::new(value);

                store = store
                    .put(index, value.clone())
                    .await
                    .expect("Failed to put data");
                values.push((index, value));
            }

            // Sync data
            store = store.sync().await.expect("Failed to sync");

            // Verify all values can be retrieved
            for (index, value) in &values {
                let retrieved = store
                    .get(*index)
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, value);
            }

            // Test next_gap on various indices
            for i in 0..10 {
                let _ = store.next_gap(i * 100);
            }

            // Sync and drop the store
            store.sync().await.expect("Failed to sync store");

            // Reopen the store
            let owned_bits = bits_for_indices(NZU64!(100), values.iter().map(|(index, _)| *index));
            let bits = owned_bits
                .iter()
                .map(|(section, bitmap)| (*section, bitmap))
                .collect();
            let mut store =
                Ordinal::<_, FixedBytes<128>>::init(context.child("second"), cfg, Some(bits))
                    .await
                    .expect("Failed to initialize store");

            // Verify all values are still there after restart
            for (index, value) in &values {
                let retrieved = store
                    .get(*index)
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, value);
            }

            // Add more values after restart
            for _ in 0..10 {
                let mut index_bytes = [0u8; 8];
                context.fill_bytes(&mut index_bytes);
                let index = u64::from_be_bytes(index_bytes) % 10000;

                let mut value = [0u8; 128];
                context.fill_bytes(&mut value);
                let value = FixedBytes::<128>::new(value);

                store = store.put(index, value).await.expect("Failed to put data");
            }

            // Final sync
            store.sync().await.expect("Failed to sync");

            // Return the auditor state for comparison
            context.auditor().state()
        })
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_determinism() {
        let state1 = test_operations_and_restart(100);
        let state2 = test_operations_and_restart(100);
        assert_eq!(state1, state2);
    }

    #[test_traced]
    fn test_prune_basic() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100), // Small blobs to test multiple blob handling
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert data across multiple blobs
            let values = vec![
                (0u64, FixedBytes::new([0u8; 32])),     // Blob 0
                (50u64, FixedBytes::new([50u8; 32])),   // Blob 0
                (100u64, FixedBytes::new([100u8; 32])), // Blob 1
                (150u64, FixedBytes::new([150u8; 32])), // Blob 1
                (200u64, FixedBytes::new([200u8; 32])), // Blob 2
                (300u64, FixedBytes::new([44u8; 32])),  // Blob 3
            ];

            for (index, value) in &values {
                store = store
                    .put(*index, value.clone())
                    .await
                    .expect("Failed to put data");
            }
            store = store.sync().await.unwrap();

            // Verify all values exist
            for (index, value) in &values {
                assert_eq!(store.get(*index).await.unwrap().unwrap(), *value);
            }

            // Prune up to index 150 (should remove blob 0 only)
            store = store.prune(150).await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 1"));

            // Verify pruned data is gone
            assert!(!store.has(0));
            assert!(!store.has(50));
            assert!(store.get(0).await.unwrap().is_none());
            assert!(store.get(50).await.unwrap().is_none());

            // Blob 1 stays on disk, but only indices from 150 onward are readable.
            assert!(!store.has(100));
            assert!(store.has(150));
            assert!(store.has(200));
            assert!(store.has(300));
            assert_eq!(store.get(100).await.unwrap(), None);
            assert_eq!(store.get(150).await.unwrap().unwrap(), values[3].1);
            assert_eq!(store.get(200).await.unwrap().unwrap(), values[4].1);
            assert_eq!(store.get(300).await.unwrap().unwrap(), values[5].1);

            // Prune more aggressively - up to index 250 (should remove blob 1)
            store = store.prune(250).await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 2"));

            // Verify more data is pruned
            assert!(!store.has(100));
            assert!(!store.has(150));
            assert!(store.get(100).await.unwrap().is_none());
            assert!(store.get(150).await.unwrap().is_none());

            // Index 200 is hidden even though blob 2 is still present.
            assert!(!store.has(200));
            assert!(store.has(300));
            assert_eq!(store.get(200).await.unwrap(), None);
            assert_eq!(store.get(300).await.unwrap().unwrap(), values[5].1);
        });
    }

    #[test_traced]
    fn test_prune_with_gaps() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert sparse data with gaps
            store = store.put(5, FixedBytes::new([5u8; 32])).await.unwrap();
            store = store.put(105, FixedBytes::new([105u8; 32])).await.unwrap();
            store = store.put(305, FixedBytes::new([49u8; 32])).await.unwrap();
            store = store.sync().await.unwrap();

            // Check gaps before pruning
            let (current_end, next_start) = store.next_gap(0);
            assert!(current_end.is_none());
            assert_eq!(next_start, Some(5));

            let (current_end, next_start) = store.next_gap(5);
            assert_eq!(current_end, Some(5));
            assert_eq!(next_start, Some(105));

            // Prune up to index 150 (should remove blob 0)
            store = store.prune(150).await.unwrap();

            // Verify pruned data is gone
            assert!(!store.has(5));
            assert!(store.get(5).await.unwrap().is_none());

            // Gap queries skip the hidden index in the retained blob.
            assert!(!store.has(105));
            assert!(store.has(305));

            let (current_end, next_start) = store.next_gap(0);
            assert!(current_end.is_none());
            assert_eq!(next_start, Some(305));

            let (current_end, next_start) = store.next_gap(105);
            assert_eq!(current_end, None);
            assert_eq!(next_start, Some(305));
        });
    }

    #[test_traced]
    fn test_prune_before_first_record() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert data
            store = store.put(100, FixedBytes::new([100u8; 32])).await.unwrap();
            store = store.put(200, FixedBytes::new([200u8; 32])).await.unwrap();
            store = store.sync().await.unwrap();

            // Raise the write floor below the first stored record.
            store = store.prune(50).await.unwrap();

            // Verify no data was actually pruned
            assert!(store.has(100));
            assert!(store.has(200));
            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 0"));

            // Advancing to the first record still removes no blobs.
            store = store.prune(100).await.unwrap();

            // Verify still no data pruned
            assert!(store.has(100));
            assert!(store.has(200));
            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 0"));
        });
    }

    #[test_traced]
    fn test_prune_empty_store() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Try to prune empty store
            store = store.prune(1000).await.unwrap();

            // A boundary set on an empty store still excludes late writes.
            store = store.put(0, FixedBytes::new([0u8; 32])).await.unwrap();
            store = store.put(1000, FixedBytes::new([1u8; 32])).await.unwrap();
            assert!(!store.has(0));
            assert!(store.has(1000));
        });
    }

    #[test_traced]
    fn test_prune_after_restart() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store and add data
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                store = store.put(0, FixedBytes::new([0u8; 32])).await.unwrap();
                store = store.put(100, FixedBytes::new([100u8; 32])).await.unwrap();
                store = store.put(200, FixedBytes::new([200u8; 32])).await.unwrap();
                store.sync().await.unwrap();
            }

            // Reopen with bits and prune
            {
                let mut bits0 = BitMap::zeroes(100);
                bits0.set(0, true);
                let mut bits1 = BitMap::zeroes(100);
                bits1.set(0, true);
                let mut bits2 = BitMap::zeroes(100);
                bits2.set(0, true);
                let bits0 = Some(bits0);
                let bits1 = Some(bits1);
                let bits2 = Some(bits2);
                let mut bits = BTreeMap::new();
                bits.insert(0, &bits0);
                bits.insert(1, &bits1);
                bits.insert(2, &bits2);
                let mut store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(bits),
                )
                .await
                .expect("Failed to initialize store");

                // Verify data is there
                assert!(store.has(0));
                assert!(store.has(100));
                assert!(store.has(200));

                // Prune up to index 150
                store = store.prune(150).await.unwrap();

                // A lower request and a late put cannot expose or overwrite the hidden record.
                store = store.prune(100).await.unwrap();
                store = store.put(100, FixedBytes::new([77u8; 32])).await.unwrap();
                assert!(!store.has(0));
                assert!(!store.has(100));
                assert!(store.has(200));

                store.sync().await.unwrap();
            }

            // The bitmap restores the hidden record in the retained blob.
            {
                let mut bits1 = BitMap::zeroes(100);
                bits1.set(0, true);
                let mut bits2 = BitMap::zeroes(100);
                bits2.set(0, true);
                let bits1 = Some(bits1);
                let bits2 = Some(bits2);
                let mut bits = BTreeMap::new();
                bits.insert(1, &bits1);
                bits.insert(2, &bits2);
                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("third"),
                    cfg.clone(),
                    Some(bits),
                )
                .await
                .expect("Failed to initialize store");

                assert!(!store.has(0));
                assert!(store.has(100));
                assert!(store.has(200));

                // The late put did not overwrite the record protected by the bitmap.
                assert_eq!(
                    store.get(100).await.unwrap(),
                    Some(FixedBytes::new([100; 32]))
                );

                // The first gap now ends at the restored index.
                let (current_end, next_start) = store.next_gap(0);
                assert!(current_end.is_none());
                assert_eq!(next_start, Some(100));
            }
        });
    }

    #[test_traced]
    fn test_prune_multiple_operations() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(50), // Smaller blobs for more granular testing
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert data across many blobs
            let mut values = Vec::new();
            for i in 0..10 {
                let index = i * 50 + 25; // Middle of each blob
                let value = FixedBytes::new([i as u8; 32]);
                store = store.put(index, value.clone()).await.unwrap();
                values.push((index, value));
            }
            store = store.sync().await.unwrap();

            // Prune incrementally
            for i in 1..5 {
                let prune_index = i * 50 + 10;
                store = store.prune(prune_index).await.unwrap();

                // Verify appropriate data is pruned
                for (index, _) in &values {
                    if *index < prune_index {
                        assert!(!store.has(*index), "Index {index} should be pruned");
                    } else {
                        assert!(store.has(*index), "Index {index} should not be pruned");
                    }
                }
            }

            // Check final state
            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 4"));

            // Verify remaining data
            for i in 4..10 {
                let index = i * 50 + 25;
                assert!(store.has(index));
                assert_eq!(
                    store.get(index).await.unwrap().unwrap(),
                    values[i as usize].1
                );
            }
        });
    }

    #[test_traced]
    fn test_prune_blob_boundaries() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert data at blob boundaries
            store = store.put(0, FixedBytes::new([0u8; 32])).await.unwrap(); // Start of blob 0
            store = store.put(99, FixedBytes::new([99u8; 32])).await.unwrap(); // End of blob 0
            store = store.put(100, FixedBytes::new([100u8; 32])).await.unwrap(); // Start of blob 1
            store = store.put(199, FixedBytes::new([199u8; 32])).await.unwrap(); // End of blob 1
            store = store.put(200, FixedBytes::new([200u8; 32])).await.unwrap(); // Start of blob 2
            store = store.sync().await.unwrap();

            // Test various pruning points around boundaries

            // Prune exactly at blob boundary (100) - should prune blob 0
            store = store.prune(100).await.unwrap();
            assert!(!store.has(0));
            assert!(!store.has(99));
            assert!(store.has(100));
            assert!(store.has(199));
            assert!(store.has(200));

            // Keep blob 1 for its last record and hide every earlier index.
            store = store.prune(199).await.unwrap();
            assert!(!store.has(100));
            assert!(store.has(199));
            assert!(store.has(200));

            // Prune exactly at next boundary (200) - should prune blob 1
            store = store.prune(200).await.unwrap();
            assert!(!store.has(100));
            assert!(!store.has(199));
            assert!(store.has(200));

            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 2"));
        });
    }

    #[test_traced]
    fn test_prune_non_contiguous_sections() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert data in non-contiguous sections (0, 2, 5, 7)
            store = store.put(0, FixedBytes::new([0u8; 32])).await.unwrap(); // Section 0
            store = store.put(250, FixedBytes::new([50u8; 32])).await.unwrap(); // Section 2 (250/100 = 2)
            store = store.put(500, FixedBytes::new([44u8; 32])).await.unwrap(); // Section 5 (500/100 = 5)
            store = store.put(750, FixedBytes::new([45u8; 32])).await.unwrap(); // Section 7 (750/100 = 7)
            store = store.sync().await.unwrap();

            // Verify all data exists initially
            assert!(store.has(0));
            assert!(store.has(250));
            assert!(store.has(500));
            assert!(store.has(750));

            // Prune up to section 3 (index 300) - should remove sections 0 and 2
            store = store.prune(300).await.unwrap();

            // Verify correct data was pruned
            assert!(!store.has(0)); // Section 0 pruned
            assert!(!store.has(250)); // Section 2 pruned
            assert!(store.has(500)); // Section 5 remains
            assert!(store.has(750)); // Section 7 remains

            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 2"));

            // Prune up to section 6 (index 600) - should remove section 5
            store = store.prune(600).await.unwrap();

            // Verify section 5 was pruned
            assert!(!store.has(500)); // Section 5 pruned
            assert!(store.has(750)); // Section 7 remains

            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 3"));

            // Prune everything - should remove section 7
            store = store.prune(1000).await.unwrap();

            // Verify all data is gone
            assert!(!store.has(750)); // Section 7 pruned

            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 4"));
        });
    }

    #[test_traced]
    fn test_prune_removes_correct_pending() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(100),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("storage"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");

            // Insert and sync some data in blob 0
            store = store.put(5, FixedBytes::new([5u8; 32])).await.unwrap();
            store = store.sync().await.unwrap();

            // Add pending entries to blob 0 and blob 1
            store = store.put(10, FixedBytes::new([10u8; 32])).await.unwrap(); // blob 0
            store = store.put(110, FixedBytes::new([110u8; 32])).await.unwrap(); // blob 1

            // Verify all data is visible before pruning
            assert!(store.has(5));
            assert!(store.has(10));
            assert!(store.has(110));

            // Prune through the first blob while keeping the pending write at 110.
            store = store.prune(110).await.unwrap();

            // Verify that synced and pending entries in blob 0 are removed.
            assert!(!store.has(5));
            assert!(!store.has(10));

            // Verify that the pending entry in blob 1 remains.
            assert!(store.has(110));
            assert_eq!(
                store.get(110).await.unwrap().unwrap(),
                FixedBytes::new([110u8; 32])
            );

            // Sync the remaining pending entry and verify it's still there.
            store = store.sync().await.unwrap();
            assert!(store.has(110));
            assert_eq!(
                store.get(110).await.unwrap().unwrap(),
                FixedBytes::new([110u8; 32])
            );
        });
    }

    #[test_traced]
    fn test_init_without_bits_deletes_existing_data() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(10), // Small blob size for testing
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data across multiple sections
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Section 0 (indices 0-9)
                store = store.put(0, FixedBytes::new([0u8; 32])).await.unwrap();
                store = store.put(5, FixedBytes::new([5u8; 32])).await.unwrap();
                store = store.put(9, FixedBytes::new([9u8; 32])).await.unwrap();

                // Section 1 (indices 10-19)
                store = store.put(10, FixedBytes::new([10u8; 32])).await.unwrap();
                store = store.put(15, FixedBytes::new([15u8; 32])).await.unwrap();

                // Section 2 (indices 20-29)
                store = store.put(25, FixedBytes::new([25u8; 32])).await.unwrap();

                store.sync().await.unwrap();
            }

            // Reinitialize with bits = None, deleting uncheckpointed data.
            {
                let store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("second"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                assert!(!store.has(0));
                assert!(!store.has(5));
                assert!(!store.has(9));
                assert!(!store.has(10));
                assert!(!store.has(15));
                assert!(!store.has(25));
                assert!(!store.has(1));
                assert!(!store.has(11));
                assert!(!store.has(20));
            }
        });
    }

    #[test_traced]
    fn test_init_empty_hashmap() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(10),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                store = store.put(0, FixedBytes::new([0u8; 32])).await.unwrap();
                store = store.put(10, FixedBytes::new([10u8; 32])).await.unwrap();
                store = store.put(20, FixedBytes::new([20u8; 32])).await.unwrap();

                store.sync().await.unwrap();
            }

            // Reinitialize with an empty map, deleting every stored section.
            {
                let bits: BTreeMap<u64, &Option<BitMap>> = BTreeMap::new();
                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(bits),
                )
                .await
                .expect("Failed to initialize store with bits");

                // No records should be available since no sections were in the bits map
                assert!(!store.has(0));
                assert!(!store.has(10));
                assert!(!store.has(20));
            }

            // The explicit empty map deletes the uncheckpointed blobs.
            {
                let mut section = BitMap::zeroes(10);
                section.set(0, true);
                let section = Some(section);
                let mut bits = BTreeMap::new();
                bits.insert(0, &section);
                let result = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("third"),
                    cfg.clone(),
                    Some(bits),
                )
                .await;
                assert!(matches!(result, Err(Error::MissingRecord(0))));
            }
        });
    }

    #[test_traced]
    fn test_init_selective_sections() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(10),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data in multiple sections
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Section 0 (indices 0-9)
                for i in 0..10 {
                    store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
                }

                // Section 1 (indices 10-19)
                for i in 10..20 {
                    store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
                }

                // Section 2 (indices 20-29)
                for i in 20..30 {
                    store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
                }

                store.sync().await.unwrap();
            }

            // Reinitialize with bits for only section 1
            {
                let mut bits_map: BTreeMap<u64, &Option<BitMap>> = BTreeMap::new();

                // Create a BitMap that marks indices 12, 15, and 18 as present
                let mut bitmap = BitMap::zeroes(10);
                bitmap.set(2, true); // Index 12 (offset 2 in section 1)
                bitmap.set(5, true); // Index 15 (offset 5 in section 1)
                bitmap.set(8, true); // Index 18 (offset 8 in section 1)
                let bitmap_option = Some(bitmap);

                bits_map.insert(1, &bitmap_option);

                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(bits_map),
                )
                .await
                .expect("Failed to initialize store with bits");

                // Only specified indices from section 1 should be available
                assert!(store.has(12));
                assert!(store.has(15));
                assert!(store.has(18));

                // Other indices from section 1 should not be available
                assert!(!store.has(10));
                assert!(!store.has(11));
                assert!(!store.has(13));
                assert!(!store.has(14));
                assert!(!store.has(16));
                assert!(!store.has(17));
                assert!(!store.has(19));

                // All indices from sections 0 and 2 should not be available
                for i in 0..10 {
                    assert!(!store.has(i));
                }
                for i in 20..30 {
                    assert!(!store.has(i));
                }

                // Verify the available values
                assert_eq!(
                    store.get(12).await.unwrap().unwrap(),
                    FixedBytes::new([12u8; 32])
                );
                assert_eq!(
                    store.get(15).await.unwrap().unwrap(),
                    FixedBytes::new([15u8; 32])
                );
                assert_eq!(
                    store.get(18).await.unwrap().unwrap(),
                    FixedBytes::new([18u8; 32])
                );
            }

            // Unselected records in a retained section are physically cleared. A later
            // bitmap claiming a cleared record is trusted at init (the bitmap proves
            // membership), so the damage surfaces at get.
            {
                let mut bitmap = BitMap::zeroes(10);
                bitmap.set(0, true); // Index 10
                let bitmap_option = Some(bitmap);
                let mut bits_map: BTreeMap<u64, &Option<BitMap>> = BTreeMap::new();
                bits_map.insert(1, &bitmap_option);
                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("third"),
                    cfg.clone(),
                    Some(bits_map),
                )
                .await
                .expect("Failed to initialize store with bits");
                assert!(store.has(10));
                assert!(matches!(store.get(10).await, Err(Error::InvalidRecord(10))));
            }
        });
    }

    #[test_traced]
    fn test_init_none_option_all_records_exist() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(5),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with all records in a section
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Fill section 1 completely (indices 5-9)
                for i in 5..10 {
                    store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
                }

                store.sync().await.unwrap();
            }

            // Reinitialize with None option for section 1 (expects all records)
            {
                let mut bits_map: BTreeMap<u64, &Option<BitMap>> = BTreeMap::new();
                let none_option: Option<BitMap> = None;
                bits_map.insert(1, &none_option);

                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(bits_map),
                )
                .await
                .expect("Failed to initialize store with bits");

                // All records in section 1 should be available
                for i in 5..10 {
                    assert!(store.has(i));
                    assert_eq!(
                        store.get(i).await.unwrap().unwrap(),
                        FixedBytes::new([i as u8; 32])
                    );
                }
            }
        });
    }

    #[test_traced]
    #[should_panic(expected = "Failed to initialize store with bits: MissingRecord(6)")]
    fn test_init_none_option_missing_record_panics() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(5),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with missing record in a section
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Fill section 1 partially (skip index 6)
                store = store.put(5, FixedBytes::new([5u8; 32])).await.unwrap();
                // Skip index 6
                store = store.put(7, FixedBytes::new([7u8; 32])).await.unwrap();
                store = store.put(8, FixedBytes::new([8u8; 32])).await.unwrap();
                store = store.put(9, FixedBytes::new([9u8; 32])).await.unwrap();

                store.sync().await.unwrap();
            }

            // Reinitialize with None option for section 1 (expects all records)
            // This should panic because index 6 is missing
            {
                let mut bits_map: BTreeMap<u64, &Option<BitMap>> = BTreeMap::new();
                let none_option: Option<BitMap> = None;
                bits_map.insert(1, &none_option);

                let _store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(bits_map),
                )
                .await
                .expect("Failed to initialize store with bits");
            }
        });
    }

    #[test_traced]
    fn test_init_mixed_sections() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(5),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data in multiple sections
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Section 0: indices 0-4 (fill completely)
                for i in 0..5 {
                    store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
                }

                // Section 1: indices 5-9 (fill partially)
                store = store.put(5, FixedBytes::new([5u8; 32])).await.unwrap();
                store = store.put(7, FixedBytes::new([7u8; 32])).await.unwrap();
                store = store.put(9, FixedBytes::new([9u8; 32])).await.unwrap();

                // Section 2: indices 10-14 (fill completely)
                for i in 10..15 {
                    store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
                }

                store.sync().await.unwrap();
            }

            // Reinitialize with mixed bits configuration
            {
                let mut bits_map: BTreeMap<u64, &Option<BitMap>> = BTreeMap::new();

                // Section 0: None option (expects all records)
                let none_option: Option<BitMap> = None;
                bits_map.insert(0, &none_option);

                // Section 1: BitMap with specific indices
                let mut bitmap1 = BitMap::zeroes(5);
                bitmap1.set(0, true); // Index 5
                bitmap1.set(2, true); // Index 7
                // Note: not setting bit for index 9, so it should be ignored
                let bitmap1_option = Some(bitmap1);
                bits_map.insert(1, &bitmap1_option);

                // Section 2: Not in map, so it should be removed entirely.

                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(bits_map),
                )
                .await
                .expect("Failed to initialize store with bits");

                // All records from section 0 should be available
                for i in 0..5 {
                    assert!(store.has(i));
                    assert_eq!(
                        store.get(i).await.unwrap().unwrap(),
                        FixedBytes::new([i as u8; 32])
                    );
                }

                // Only specified records from section 1 should be available
                assert!(store.has(5));
                assert!(store.has(7));
                assert!(!store.has(6));
                assert!(!store.has(8));
                assert!(!store.has(9)); // Not set in bitmap

                // No records from section 2 should be available
                for i in 10..15 {
                    assert!(!store.has(i));
                }
            }
        });
    }

    #[test_traced]
    fn test_marked_record_damage_surfaces_at_get() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(5),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with data and corrupt one record
            {
                let mut store =
                    Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Section 0: indices 0-4
                for i in 0..5 {
                    store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
                }

                store.sync().await.unwrap();
            }

            // Corrupt record at index 2
            {
                let (blob, _) = context
                    .open("test-ordinal", &0u64.to_be_bytes())
                    .await
                    .unwrap();
                // Corrupt the CRC of record at index 2
                let offset = 2 * 36 + 32; // 2 * record_size + value_size
                blob.write_at(offset, vec![0xFF], WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reinitialize with bits that include the corrupted record
            {
                let mut bits_map: BTreeMap<u64, &Option<BitMap>> = BTreeMap::new();

                // Create a BitMap that includes the corrupted record. The bitmap proves
                // membership, so the record is not re-read at startup and the damage
                // surfaces at get.
                let mut bitmap = BitMap::zeroes(5);
                bitmap.set(0, true); // Index 0
                bitmap.set(2, true); // Index 2 (corrupted)
                bitmap.set(4, true); // Index 4
                let bitmap_option = Some(bitmap);
                bits_map.insert(0, &bitmap_option);

                let store = Ordinal::<_, FixedBytes<32>>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(bits_map),
                )
                .await
                .expect("Failed to initialize store with bits");
                assert_eq!(
                    store.get(0).await.unwrap(),
                    Some(FixedBytes::new([0u8; 32]))
                );
                assert!(store.get(2).await.is_err());
                assert_eq!(
                    store.get(4).await.unwrap(),
                    Some(FixedBytes::new([4u8; 32]))
                );
            }
        });
    }

    /// A dummy value that will fail parsing if the value is 0.
    #[derive(Debug, PartialEq, Eq)]
    pub struct DummyValue {
        pub value: u64,
    }

    impl Write for DummyValue {
        fn write(&self, buf: &mut impl BufMut) {
            self.value.write(buf);
        }
    }

    impl Read for DummyValue {
        type Cfg = ();

        fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
            let value = u64::read(buf)?;
            if value == 0 {
                return Err(commonware_codec::Error::Invalid(
                    "DummyValue",
                    "value must be non-zero",
                ));
            }
            Ok(Self { value })
        }
    }

    impl FixedSize for DummyValue {
        const SIZE: usize = u64::SIZE;
    }

    /// A captured reader reports a record that fails validation as [Error::InvalidRecord], as
    /// [Ordinal::get] does.
    #[test_traced]
    fn test_reader_reports_invalid_record() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(10),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store = Ordinal::<_, DummyValue>::init(context.child("store"), cfg, None)
                .await
                .unwrap();
            store = store.put(11, DummyValue { value: 11 }).await.unwrap();
            store = store.put(12, DummyValue { value: 0 }).await.unwrap();
            store = store.sync().await.unwrap();

            let reader = store.capture(1).unwrap();
            assert_eq!(reader.get(11).await.unwrap(), DummyValue { value: 11 });
            assert!(matches!(
                reader.get(12).await,
                Err(Error::InvalidRecord(12))
            ));
            store.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_skip_unparseable_record() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-ordinal".into(),
                items_per_blob: NZU64!(1),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };

            // Create store with records, including one that will fail to parse if recovered.
            {
                let mut store =
                    Ordinal::<_, DummyValue>::init(context.child("first"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                // Add records at indices 1, 2, 4
                store = store.put(1, DummyValue { value: 1 }).await.unwrap();
                store = store.put(2, DummyValue { value: 0 }).await.unwrap(); // will fail parsing
                store = store.put(4, DummyValue { value: 4 }).await.unwrap();

                store = store.sync().await.unwrap();

                // A record whose CRC matches but whose value fails to parse is invalid
                assert!(matches!(store.get(2).await, Err(Error::InvalidRecord(2))));
            }

            // Reinitialize without bits and verify uncheckpointed data is deleted.
            {
                let store =
                    Ordinal::<_, DummyValue>::init(context.child("second"), cfg.clone(), None)
                        .await
                        .expect("Failed to initialize store");

                assert!(!store.has(1));
                assert!(!store.has(2));
                assert!(!store.has(4));
            }
        });
    }

    /// Config with two records per section.
    fn config() -> Config {
        Config {
            partition: "test-ordinal".into(),
            items_per_blob: NZU64!(2),
            write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
            replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
        }
    }

    /// Fill sections 0 and 1 with two records each and sync.
    async fn fill(context: deterministic::Context, cfg: &Config) {
        let mut store = Ordinal::<_, FixedBytes<32>>::init(context, cfg.clone(), None)
            .await
            .expect("Failed to initialize store");
        for i in 0..4 {
            store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
        }
        store.sync().await.expect("Failed to sync data");
    }

    /// Tear the last byte off a stored section so its length is no longer record-aligned.
    async fn tear(context: &deterministic::Context, cfg: &Config, section: u64) {
        let (blob, len) = context
            .open(&cfg.partition, &section.to_be_bytes())
            .await
            .expect("Failed to open blob");
        blob.resize(len - 1).await.expect("Failed to tear tail");
        blob.sync().await.expect("Failed to sync torn tail");
    }

    /// Recover through a delayed-sync backend, returning the store and the number of blob syncs
    /// recovery issued.
    async fn recover(
        context: deterministic::Context,
        cfg: &Config,
        bits: BTreeMap<u64, &Option<BitMap>>,
    ) -> (
        Ordinal<DelayedSyncContext<deterministic::Context>, FixedBytes<32>>,
        usize,
    ) {
        // Arming counts every blob sync from here on and holds the first one until
        // `drive_pending_syncs` releases it.
        let pending = PendingSyncs::default();
        pending.arm();
        let delayed = DelayedSyncContext {
            inner: context,
            pending: pending.clone(),
        };
        let store = drive_pending_syncs(&pending, Ordinal::init(delayed, cfg.clone(), Some(bits)))
            .await
            .expect("Failed to initialize store");
        (store, pending.calls())
    }

    /// Recovering aligned sections that the bits keep whole issues no blob sync.
    #[test_traced]
    fn test_init_clean_sections_sync_nothing() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Fill two sections
            let cfg = config();
            fill(context.child("first"), &cfg).await;

            // Recover with both sections kept whole
            let none = None;
            let bits = BTreeMap::from([(0, &none), (1, &none)]);
            let (store, calls) = recover(context.child("second"), &cfg, bits).await;

            // Both sections are retained as stored, so recovery has nothing to sync
            assert_eq!(calls, 0);
            for i in 0..4 {
                assert!(store.has(i));
            }
        });
    }

    /// A torn section the bits omit, or whose bitmap marks no record, is removed without being
    /// opened or repaired.
    #[rstest::rstest]
    #[case::omitted(false)]
    #[case::unmarked(true)]
    #[test_traced]
    fn test_init_removes_uncovered_torn_section_unopened(#[case] unmarked: bool) {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Fill two sections and tear the tail of section 1
            let cfg = config();
            fill(context.child("first"), &cfg).await;
            tear(&context, &cfg, 1).await;

            // Hold section 1 open so any open of it by recovery fails with BlobAlreadyOpen
            let (held, _) = context
                .open(&cfg.partition, &1u64.to_be_bytes())
                .await
                .expect("Failed to open blob");

            // Recover with section 0 kept whole and section 1 omitted or unmarked
            let none = None;
            let zeroes = Some(BitMap::zeroes(2));
            let mut bits = BTreeMap::from([(0, &none)]);
            if unmarked {
                bits.insert(1, &zeroes);
            }
            let (store, calls) = recover(context.child("second"), &cfg, bits).await;

            // Section 0 is retained as stored and section 1 is removed unopened, so recovery
            // has nothing to sync
            assert_eq!(calls, 0);
            assert!(store.has(0));
            assert!(store.has(1));
            assert!(!store.has(2));
            assert!(!store.has(3));
            assert_eq!(
                store.get(1).await.unwrap().unwrap(),
                FixedBytes::new([1u8; 32])
            );
            assert_eq!(
                context.scan(&cfg.partition).await.unwrap(),
                vec![0u64.to_be_bytes().to_vec()]
            );
            drop(held);
        });
    }

    /// A partition that refuses syncs does not fail recovery when only uncovered sections are torn.
    #[test_traced]
    fn test_init_ignores_uncovered_torn_section_sync_fault() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Fill two sections and tear the tail of section 1
            let cfg = config();
            fill(context.child("first"), &cfg).await;
            tear(&context, &cfg, 1).await;

            // Refuse every sync on the index partition, which repairing section 1 would need
            let faulty = SyncFaultContext {
                inner: context.child("second"),
                fail_partition: cfg.partition.clone(),
            };

            // Recover with only section 0 covered, which needs no sync
            let none = None;
            let bits = BTreeMap::from([(0, &none)]);
            let store = Ordinal::<_, FixedBytes<32>>::init(faulty, cfg.clone(), Some(bits))
                .await
                .expect("Failed to initialize store");

            // Section 0 is retained and section 1 is removed without repair
            assert!(store.has(0));
            assert!(store.has(1));
            assert!(!store.has(2));
            assert!(!store.has(3));
            assert_eq!(
                context.scan(&cfg.partition).await.unwrap(),
                vec![0u64.to_be_bytes().to_vec()]
            );
        });
    }

    /// A torn tail in a covered section is still truncated to whole records and synced.
    #[test_traced]
    fn test_init_repairs_covered_torn_section() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Fill two sections and tear the tail of section 0
            let cfg = config();
            fill(context.child("first"), &cfg).await;
            tear(&context, &cfg, 0).await;

            // Recover with section 0 marking only its first record and section 1 kept whole
            let mut bitmap = BitMap::zeroes(2);
            bitmap.set(0, true);
            let partial = Some(bitmap);
            let none = None;
            let bits = BTreeMap::from([(0, &partial), (1, &none)]);
            let (store, calls) = recover(context.child("second"), &cfg, bits).await;

            // Only the tail repair syncs the retained section. Truncation already removed the
            // unmarked record, so clearing has nothing to write.
            assert_eq!(calls, 1);
            assert!(store.has(0));
            assert!(!store.has(1));
            assert!(store.has(2));
            assert!(store.has(3));
            assert_eq!(
                store.get(0).await.unwrap().unwrap(),
                FixedBytes::new([0u8; 32])
            );
            drop(store);

            // The repaired blob holds exactly the surviving record
            let (_, len) = context
                .open(&cfg.partition, &0u64.to_be_bytes())
                .await
                .expect("Failed to open blob");
            assert_eq!(len, (FixedBytes::<32>::SIZE + u32::SIZE) as u64);
        });
    }

    /// A section kept whole must hold exactly `items_per_blob` records, so a blob holding more
    /// (written under a larger `items_per_blob`) fails initialization instead of hiding records.
    #[test_traced]
    fn test_init_rejects_whole_section_with_extra_records() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Fill one section of eight records
            let mut cfg = Config {
                partition: "test-ordinal-whole".into(),
                items_per_blob: NZU64!(8),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");
            for i in 0..8 {
                store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
            }
            store.sync().await.expect("Failed to sync data");

            // Reopen with four items per blob and the section kept whole
            cfg.items_per_blob = NZU64!(4);
            let none = None;
            let bits = BTreeMap::from([(0, &none)]);
            let result = Ordinal::<_, FixedBytes<32>>::init(
                context.child("second"),
                cfg.clone(),
                Some(bits),
            )
            .await;
            assert!(matches!(result, Err(Error::InvalidRecord(4))), "{result:?}");

            // The original size still opens the section
            cfg.items_per_blob = NZU64!(8);
            let bits = BTreeMap::from([(0, &none)]);
            let store = Ordinal::<_, FixedBytes<32>>::init(context.child("third"), cfg, Some(bits))
                .await
                .expect("Failed to initialize store");
            for i in 0..8 {
                assert!(store.has(i));
            }
        });
    }

    /// Build a store with records at indices 1 and 900 of a 1000-record section, synced.
    async fn fill_sparse(context: deterministic::Context, write_buffer: usize) -> Config {
        let cfg = Config {
            partition: "test-ordinal-sparse".into(),
            items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
            write_buffer: NonZeroUsize::new(write_buffer).unwrap(),
            replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
        };
        let mut store = Ordinal::<_, FixedBytes<32>>::init(context, cfg.clone(), None)
            .await
            .expect("Failed to initialize store");
        store = store.put(1, FixedBytes::new([1u8; 32])).await.unwrap();
        store = store.put(900, FixedBytes::new([9u8; 32])).await.unwrap();
        store.sync().await.expect("Failed to sync data");
        cfg
    }

    /// Recovering a sparse section clears each run of unmarked slots with one write per
    /// `write_buffer` bytes.
    #[rstest::rstest]
    #[case::one_write_per_run(36 * DEFAULT_ITEMS_PER_BLOB as usize, 2)]
    #[case::chunked_runs(36 * 100, 10)]
    #[test_traced]
    fn test_init_clears_unmarked_runs(#[case] write_buffer: usize, #[case] writes: usize) {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = fill_sparse(context.child("first"), write_buffer).await;

            // Recover with the two stored records marked, recording every blob write
            let mut bitmap = BitMap::zeroes(DEFAULT_ITEMS_PER_BLOB);
            bitmap.set(1, true);
            bitmap.set(900, true);
            let marked = Some(bitmap);
            let bits = BTreeMap::from([(0, &marked)]);
            let (recording, recordings) = RecordingContext::new(context.child("second"));
            let store = Ordinal::<_, FixedBytes<32>>::init(recording, cfg, Some(bits))
                .await
                .expect("Failed to initialize store");

            // Slot 0 and slots 2..900 are the two unmarked runs
            assert_eq!(recordings.snapshot().writes.len(), writes);
            assert!(store.has(1));
            assert!(store.has(900));
            assert!(!store.has(0));
            assert!(!store.has(2));
            assert!(!store.has(899));
        });
    }

    /// Recovery clears every unmarked slot that holds a record, including slots past the end of a
    /// bitmap, leaving marked records untouched.
    #[test_traced]
    fn test_init_clears_unmarked_records() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Fill the first 901 slots of a section, synced
            let cfg = Config {
                partition: "test-ordinal-dense".into(),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
            };
            let mut store =
                Ordinal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize store");
            for i in 0..=900u64 {
                store = store.put(i, FixedBytes::new([i as u8; 32])).await.unwrap();
            }
            store.sync().await.expect("Failed to sync data");

            // Recover with a bitmap that marks slot 1 and ends before slot 900
            let mut bitmap = BitMap::zeroes(500);
            bitmap.set(1, true);
            let marked = Some(bitmap);
            let bits = BTreeMap::from([(0, &marked)]);
            let (store, calls) = recover(context.child("second"), &cfg, bits).await;

            // Clearing the section's unmarked slots is followed by one sync
            assert_eq!(calls, 1);
            assert!(store.has(1));
            assert!(!store.has(5));
            assert!(!store.has(900));
            drop(store);

            // Every unmarked slot now holds zeros while the marked record is intact
            let record_size = FixedBytes::<32>::SIZE + u32::SIZE;
            let (blob, len) = context
                .open(&cfg.partition, &0u64.to_be_bytes())
                .await
                .expect("Failed to open blob");
            let bytes = blob
                .read_at(0, usize::try_from(len).unwrap(), ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(bytes.len(), 901 * record_size);
            for (slot, record) in bytes.as_ref().chunks(record_size).enumerate() {
                if slot == 1 {
                    assert_eq!(&record[..32], &[1u8; 32]);
                } else {
                    assert!(record.iter().all(|byte| *byte == 0), "slot {slot}");
                }
            }
        });
    }
}
