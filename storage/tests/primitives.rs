#![cfg(feature = "std")]

mod ordinal {
    use commonware_codec::{Buf, FixedSize, Read, ReadExt, Write};
    use commonware_cryptography::Crc32;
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
    use commonware_storage::{ordinal::*, utils::bits_for_indices};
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

            // Verify remaining data is still there
            assert!(store.has(100));
            assert!(store.has(150));
            assert!(store.has(200));
            assert!(store.has(300));
            assert_eq!(store.get(100).await.unwrap().unwrap(), values[2].1);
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

            // Verify remaining data
            assert!(store.has(200));
            assert!(store.has(300));
            assert_eq!(store.get(200).await.unwrap().unwrap(), values[4].1);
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

            // Verify remaining data and gaps
            assert!(store.has(105));
            assert!(store.has(305));

            let (current_end, next_start) = store.next_gap(0);
            assert!(current_end.is_none());
            assert_eq!(next_start, Some(105));

            let (current_end, next_start) = store.next_gap(105);
            assert_eq!(current_end, Some(105));
            assert_eq!(next_start, Some(305));
        });
    }

    #[test_traced]
    fn test_prune_no_op() {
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

            // Try to prune before any data - should be no-op
            store = store.prune(50).await.unwrap();

            // Verify no data was actually pruned
            assert!(store.has(100));
            assert!(store.has(200));
            let buffer = context.encode();
            assert!(buffer.contains("pruned_total 0"));

            // Try to prune exactly at blob boundary - should be no-op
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

            // Store should still be functional
            store = store.put(0, FixedBytes::new([0u8; 32])).await.unwrap();
            assert!(store.has(0));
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

                // Verify pruning worked
                assert!(!store.has(0));
                assert!(store.has(100));
                assert!(store.has(200));

                store.sync().await.unwrap();
            }

            // Reopen again and verify pruning persisted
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

                // Check gaps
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

            // Prune just before next boundary (199) - should not prune blob 1
            store = store.prune(199).await.unwrap();
            assert!(store.has(100));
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

            // Prune up to index 100, which should remove blob 0 (indices 0-99).
            store = store.prune(150).await.unwrap();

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

mod metadata {
    use bytes::Bytes;
    use commonware_codec::{FixedSize, RangeCfg};
    use commonware_cryptography::crc32;
    use commonware_formatting::hex;
    use commonware_macros::{test_group, test_traced};
    use commonware_runtime::{
        BLOB_PAGE_SIZE, Blob, Metrics as _, ReadOptions, Runner, Storage, Supervisor as _,
        WriteOptions,
        deterministic::{self, FaultConfig, PartialWriteMode, WriteConfig},
        mocks::{
            DelayedSyncContext, PendingSyncs, RecordingContext, Recordings, WriteFaultContext,
            WriteFaults, drive_pending_syncs, fail_pending_syncs, release_pending_syncs,
        },
    };
    use commonware_storage::metadata::*;
    use commonware_utils::{Probability, Widen, probability, sequence::U64};
    use futures::FutureExt as _;
    use rand::{Rng, RngExt as _};

    fn assert_options(recordings: &Recordings, reads: &[ReadOptions], writes: &[WriteOptions]) {
        let snapshot = recordings.snapshot();
        assert_eq!(snapshot.reads.as_slice(), reads);
        assert_eq!(snapshot.writes.as_slice(), writes);
        recordings.clear();
    }

    fn assert_durability(pending: &PendingSyncs, calls: usize, starts: usize, completions: usize) {
        assert_eq!(pending.calls(), calls);
        assert_eq!(pending.starts(), starts);
        assert_eq!(pending.completions(), completions);
    }

    #[test_traced]
    fn test_io_options_and_durability() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let (recording, recordings) = RecordingContext::new(DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            });
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let key = U64::new(1);
            let extra_key = U64::new(2);
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(recording.child("first"), cfg.clone())
                    .await
                    .unwrap();

            // Seed both metadata copies so equal-size updates overwrite in place.
            metadata.put(key.clone(), vec![1; 8]);
            metadata = metadata.sync().await.unwrap();
            metadata = metadata.sync().await.unwrap();
            recordings.clear();
            pending.arm();

            // Small non-pipelined updates request durability with one complete write.
            metadata.put(key.clone(), vec![2; 8]);
            metadata = drive_pending_syncs(&pending, metadata.sync())
                .await
                .unwrap();
            assert_options(
                &recordings,
                &[],
                &[WriteOptions::SYNC | WriteOptions::DONT_CACHE],
            );
            assert_durability(&pending, 1, 0, 0);

            // Small pipelined updates use one complete write followed by a background sync.
            metadata.put(key.clone(), vec![3; 8]);
            let (next, handle) = metadata.start_sync().await.unwrap();
            metadata = next;
            drive_pending_syncs(&pending, handle).await.unwrap();
            assert_options(&recordings, &[], &[WriteOptions::DONT_CACHE]);
            assert_durability(&pending, 2, 1, 1);

            // A growing pipelined rewrite requests cache bypass and retains a started sync.
            metadata.put(extra_key.clone(), vec![4; 16]);
            let (next, handle) = metadata.start_sync().await.unwrap();
            metadata = next;
            drive_pending_syncs(&pending, handle).await.unwrap();
            assert_options(&recordings, &[], &[WriteOptions::DONT_CACHE]);
            assert_durability(&pending, 3, 2, 2);

            // A growing non-pipelined rewrite requests cache bypass and retains durability.
            metadata = drive_pending_syncs(&pending, metadata.sync())
                .await
                .unwrap();
            assert_options(
                &recordings,
                &[],
                &[WriteOptions::SYNC | WriteOptions::DONT_CACHE],
            );
            assert_durability(&pending, 4, 2, 2);

            // A shrinking pipelined rewrite requests cache bypass and retains a started sync.
            metadata.remove(&extra_key);
            let (next, handle) = metadata.start_sync().await.unwrap();
            metadata = next;
            drive_pending_syncs(&pending, handle).await.unwrap();
            assert_options(&recordings, &[], &[WriteOptions::DONT_CACHE]);
            assert_durability(&pending, 5, 3, 3);

            // A shrinking non-pipelined rewrite requests cache bypass and retains a trailing sync.
            metadata = drive_pending_syncs(&pending, metadata.sync())
                .await
                .unwrap();
            assert_options(&recordings, &[], &[WriteOptions::DONT_CACHE]);
            assert_durability(&pending, 6, 3, 3);

            // Both populated metadata copies request cache bypass when reloaded.
            drop(metadata);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(recording.child("second"), cfg)
                .await
                .unwrap();
            assert_options(
                &recordings,
                &[ReadOptions::DONT_CACHE, ReadOptions::DONT_CACHE],
                &[],
            );
            metadata.destroy().await.unwrap();
        });
    }

    fn single_key_config() -> Config<(RangeCfg<usize>, ())> {
        Config {
            partition: "test".into(),
            codec_config: ((0..).into(), ()),
        }
    }

    /// Length of the value that makes a single-key store encode to `store_len` bytes: version,
    /// key, 2-byte value length prefix, value, and checksum.
    fn single_key_value_len(store_len: u32) -> usize {
        let store_len: usize = Widen::widen(store_len);
        store_len - u64::SIZE - U64::SIZE - 2 - crc32::Digest::SIZE
    }

    /// Initialize a single-key store with both copies populated, so an equal-size update
    /// overwrites in place.
    async fn init_single_key<E: commonware_storage::Context>(
        context: E,
        value_len: usize,
    ) -> Metadata<E, U64, Vec<u8>> {
        let mut metadata = Metadata::init(context, single_key_config()).await.unwrap();
        metadata.put(U64::new(1), vec![1; value_len]);
        metadata = metadata.sync().await.unwrap();
        metadata.sync().await.unwrap()
    }

    #[rstest::rstest]
    #[test_traced]
    fn test_full_overwrite_limit(
        #[values(BLOB_PAGE_SIZE, BLOB_PAGE_SIZE + 1)] store_len: u32,
        #[values(false, true)] pipelined: bool,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let value_len = single_key_value_len(store_len);
            let (recording, recordings) = RecordingContext::new(context.child("storage"));
            let mut metadata = init_single_key(recording.child("first"), value_len).await;
            recordings.clear();

            metadata.put(U64::new(1), vec![2; value_len]);
            if pipelined {
                let (next, handle) = metadata.start_sync().await.unwrap();
                metadata = next;
                handle.await.unwrap();
            } else {
                metadata = metadata.sync().await.unwrap();
            }
            let writes = if store_len > BLOB_PAGE_SIZE {
                vec![WriteOptions::DONT_CACHE; 3]
            } else if pipelined {
                vec![WriteOptions::DONT_CACHE]
            } else {
                vec![WriteOptions::SYNC | WriteOptions::DONT_CACHE]
            };
            assert_options(&recordings, &[], &writes);
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"), "{buffer}");
            assert!(buffer.contains("sync_overwrites_total 1"), "{buffer}");

            drop(metadata);
            // The store encodes to exactly `store_len` bytes.
            let (_, len) = context.open("test", b"left").await.unwrap();
            assert_eq!(len, u64::from(store_len));
            let metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("second"), single_key_config())
                    .await
                    .unwrap();
            assert_eq!(metadata.get(&U64::new(1)), Some(&vec![2; value_len]));
        });
    }

    #[rstest::rstest]
    #[test_traced]
    fn test_overwrite_survives_crash(
        #[values(BLOB_PAGE_SIZE, BLOB_PAGE_SIZE + 1)] store_len: u32,
        #[values(false, true)] pipelined: bool,
    ) {
        let value_len = single_key_value_len(store_len);
        let ((), checkpoint) =
            deterministic::Runner::default().start_and_recover(|context| async move {
                let mut metadata = init_single_key(context, value_len).await;
                metadata.put(U64::new(1), vec![2; value_len]);
                if pipelined {
                    let (_metadata, handle) = metadata.start_sync().await.unwrap();
                    handle.await.unwrap();
                } else {
                    metadata.sync().await.unwrap();
                }
            });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context, single_key_config())
                .await
                .unwrap();
            assert_eq!(metadata.get(&U64::new(1)), Some(&vec![2; value_len]));
        });
    }

    #[rstest::rstest]
    #[case::lost(PartialWriteMode::Prefix, probability!(0.0), false)]
    #[case::torn(PartialWriteMode::Subset, probability!(0.5), false)]
    #[case::retained(PartialWriteMode::Prefix, probability!(1.0), true)]
    #[test_traced]
    fn test_overwrite_crash_during_background_sync(
        #[case] mode: PartialWriteMode,
        #[case] retention_rate: Probability,
        #[case] update_survives: bool,
        #[values(BLOB_PAGE_SIZE, BLOB_PAGE_SIZE + 1)] store_len: u32,
        #[values(2, 3)] durable: u8,
    ) {
        // A second key (8-byte key, 1-byte length prefix, 8-byte value) never changes.
        let value_len = single_key_value_len(store_len) - 17;
        let stable = vec![0xEE; 8];
        let faults = FaultConfig::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate,
            mode,
        });
        let runner = deterministic::Runner::new(
            deterministic::Config::default().with_storage_fault_config(faults),
        );
        let written = stable.clone();
        let ((), checkpoint) = runner.start_and_recover(|context| async move {
            // Started syncs park until released, so the crash lands before the overwrite is
            // durable and the retention policy decides which of its bytes survive.
            let context = DelayedSyncContext {
                inner: context,
                pending: PendingSyncs::default(),
            };
            let mut metadata = Metadata::init(context, single_key_config()).await.unwrap();
            metadata.put(U64::new(2), written);

            // Each sync makes one generation durable, alternating between the two copies, so the
            // copies hold different generations and the update targets the older one.
            for generation in 1..=durable {
                metadata.put(U64::new(1), vec![generation; value_len]);
                metadata = metadata.sync().await.unwrap();
            }
            metadata.put(U64::new(1), vec![durable + 1; value_len]);
            let (_metadata, _handle) = metadata.start_sync().await.unwrap();
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context, single_key_config())
                .await
                .unwrap();
            let expected = if update_survives {
                durable + 1
            } else {
                durable
            };
            assert_eq!(metadata.get(&U64::new(1)), Some(&vec![expected; value_len]));
            assert_eq!(metadata.get(&U64::new(2)), Some(&stable));
        });
    }

    /// An interrupted destroy removes the older copy first, so a reopen observes the newest
    /// generation or an empty store, never a superseded one. Both copy placements are covered,
    /// since the newest generation lands in `left` after an even number of syncs and in `right`
    /// after an odd number.
    #[test_traced]
    fn test_interrupted_destroy_keeps_newest_generation() {
        const PARTITION: &str = "destroy-order";
        fn config() -> Config<()> {
            Config {
                partition: PARTITION.into(),
                codec_config: (),
            }
        }
        for generations in [2u64, 3] {
            let mut found = None;
            for seed in 0..64u64 {
                let (interrupted, checkpoint) = deterministic::Runner::seeded(seed)
                    .start_and_recover(move |context| async move {
                        let mut metadata =
                            Metadata::<_, U64, u64>::init(context.child("first"), config())
                                .await
                                .unwrap();
                        for generation in 1..=generations {
                            metadata.put(U64::new(0), generation);
                            metadata = metadata.sync().await.unwrap();
                        }

                        // Fail removals at random until one destroy stops between its two copy
                        // removals.
                        *context.storage_fault_config().write() = FaultConfig {
                            remove_rate: Some(probability!(0.5)),
                            ..Default::default()
                        };
                        let failed = metadata.destroy().await.is_err();
                        *context.storage_fault_config().write() = FaultConfig::default();
                        failed
                            && context
                                .scan(PARTITION)
                                .await
                                .is_ok_and(|names| names.len() == 1)
                    });
                if interrupted {
                    found = Some(checkpoint);
                    break;
                }
            }
            let checkpoint = found.expect("some seed interrupts destroy with one copy left");
            deterministic::Runner::from(checkpoint).start(move |context| async move {
                let metadata = Metadata::<_, U64, u64>::init(context.child("second"), config())
                    .await
                    .unwrap();
                assert_eq!(metadata.get(&U64::new(0)), Some(&generations));
            });
        }
    }

    /// A destroy that observes a failed started sync returns its error before removing either
    /// copy, so both copies remain and a reopen adopts the acknowledged generation.
    #[test_traced]
    fn test_destroy_after_failed_sync_keeps_acknowledged_generation() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            fn config() -> Config<()> {
                Config {
                    partition: "destroy-failed-sync".into(),
                    codec_config: (),
                }
            }
            let pending = PendingSyncs::default();
            let mut metadata = Metadata::<_, U64, u64>::init(
                DelayedSyncContext {
                    inner: context.child("first"),
                    pending: pending.clone(),
                },
                config(),
            )
            .await
            .unwrap();
            for generation in 1..=3u64 {
                metadata.put(U64::new(0), generation);
                metadata = drive_pending_syncs(&pending, metadata.sync())
                    .await
                    .unwrap();
            }

            // Generation 4 is started, its observer dropped, and its sync fails.
            metadata.put(U64::new(0), 4);
            let (metadata, handle) = metadata.start_sync().await.unwrap();
            drop(handle);
            fail_pending_syncs(&pending);
            assert!(metadata.destroy().await.is_err());
            let metadata = Metadata::<_, U64, u64>::init(context.child("second"), config())
                .await
                .unwrap();
            assert_eq!(metadata.get(&U64::new(0)), Some(&3));
        });
    }

    #[test_traced]
    fn test_start_sync_pipelined_destroy() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();

            // Two pipelined syncs back to back: the second drains the first before targeting
            // the copy it left as last-known-durable.
            let key = U64::new(1);
            metadata.put(key.clone(), vec![3]);
            let (mut metadata, h1) = metadata.start_sync().await.unwrap();
            metadata.put(key.clone(), vec![4]);
            let (metadata, h2) = metadata.start_sync().await.unwrap();
            h1.await.unwrap();
            h2.await.unwrap();
            metadata.destroy().await.unwrap();

            // Destroy drained the pending sync, so nothing survives the reopen.
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(metadata.get(&key), None, "destroyed store must be empty");
        });
    }

    #[test_traced]
    fn test_start_sync_failure_fails_next_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(
                DelayedSyncContext {
                    inner: context.child("first"),
                    pending: pending.clone(),
                },
                cfg,
            )
            .await
            .unwrap();

            metadata.put(U64::new(1), vec![3]);
            let (mut metadata, handle) = metadata.start_sync().await.unwrap();
            fail_pending_syncs(&pending);
            assert!(handle.await.is_err());

            // The failed copy's on-disk state is unknown: the next sync observes the failure
            // and fails, consuming the store, without writing the only durable copy.
            metadata.put(U64::new(1), vec![4]);
            assert!(metadata.start_sync().await.is_err());
        });
    }

    #[test_traced]
    fn test_start_sync_dropped_handle_does_not_cancel() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(
                DelayedSyncContext {
                    inner: context.child("first"),
                    pending: pending.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();

            // Drop the handle while its sync is still parked: the sync must proceed anyway.
            let key = U64::new(1);
            metadata.put(key.clone(), vec![3]);
            let (metadata, handle) = metadata.start_sync().await.unwrap();
            drop(handle);
            release_pending_syncs(&pending);
            let metadata = drive_pending_syncs(&pending, metadata.sync())
                .await
                .unwrap();
            drop(metadata);

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(metadata.get(&key), Some(&vec![3]));
        });
    }

    #[test_traced]
    fn test_start_sync_dropped_handle_fails_next_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(
                DelayedSyncContext {
                    inner: context.child("first"),
                    pending: pending.clone(),
                },
                cfg,
            )
            .await
            .unwrap();

            // Drop the handle before its sync fails: nobody observes the failure directly,
            // but the next sync does, failing without writing the only durable copy.
            metadata.put(U64::new(1), vec![3]);
            let (metadata, handle) = metadata.start_sync().await.unwrap();
            drop(handle);
            fail_pending_syncs(&pending);

            assert!(metadata.sync().await.is_err());
        });
    }

    #[test_traced]
    fn test_start_sync_newest_copy_wins_on_reopen() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();

            let key = U64::new(1);
            metadata.put(key.clone(), vec![3]);
            let (mut metadata, h1) = metadata.start_sync().await.unwrap();
            metadata.put(key.clone(), vec![4]);
            let (metadata, h2) = metadata.start_sync().await.unwrap();
            h1.await.unwrap();
            h2.await.unwrap();
            drop(metadata);

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(metadata.get(&key), Some(&vec![4]));
        });
    }

    #[test_traced]
    fn test_start_sync_write_failure_consumes() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let faults = WriteFaults::default();
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(
                WriteFaultContext {
                    inner: context.child("first"),
                    faults: faults.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();

            // Establish a stable key order with equal-size values so later syncs take the
            // overwrite path, which mutates the target copy's state before writing.
            let key = U64::new(1);
            metadata.put(key.clone(), vec![1; 8]);
            metadata = metadata.sync().await.unwrap();
            metadata.put(key.clone(), vec![2; 8]);
            metadata = metadata.sync().await.unwrap();

            // The injected failure hits the inline writes, after the cursor has rotated onto
            // the target copy: the call fails, consuming the store.
            faults.arm();
            metadata.put(key.clone(), vec![3; 8]);
            assert!(metadata.start_sync().await.is_err());
            faults.disarm();

            // The store died with the target copy in an unknown state: a reopen recovers the
            // last durable value.
            let metadata = Metadata::<_, U64, Vec<u8>>::init(
                WriteFaultContext {
                    inner: context.child("second"),
                    faults,
                },
                cfg,
            )
            .await
            .unwrap();
            assert_eq!(metadata.get(&key), Some(&vec![2; 8]));
        });
    }

    #[test_traced]
    fn test_start_sync_second_sync_waits_for_first() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let faults = WriteFaults::default();
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(
                WriteFaultContext {
                    inner: DelayedSyncContext {
                        inner: context.child("first"),
                        pending: pending.clone(),
                    },
                    faults: faults.clone(),
                },
                cfg,
            )
            .await
            .unwrap();

            // Park the first sync, then start a second: until the first sync's fsync completes,
            // its target copy's on-disk state is unknown, so the second sync must not write a
            // single byte to the other (only durable) copy.
            let key = U64::new(1);
            metadata.put(key.clone(), vec![3]);
            let (mut metadata, handle) = metadata.start_sync().await.unwrap();
            metadata.put(key.clone(), vec![4]);
            let writes_before = faults.writes();
            let mut second = Box::pin(metadata.sync());
            for _ in 0..8 {
                assert!((&mut second).now_or_never().is_none());
            }
            assert_eq!(faults.writes(), writes_before, "second sync must not write");
            assert_eq!(
                pending.starts(),
                1,
                "second sync must not start a blob sync"
            );

            release_pending_syncs(&pending);
            handle.await.unwrap();
            let metadata = drive_pending_syncs(&pending, second).await.unwrap();
            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_put_get_clear() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg)
                .await
                .unwrap();

            // Get a key that doesn't exist
            let key = U64::new(42);
            let value = metadata.get(&key);
            assert!(value.is_none());

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 0"));
            assert!(buffer.contains("first_sync_overwrites_total 0"));
            assert!(buffer.contains("first_keys 0"));

            // Put a key
            let hello = b"hello".to_vec();
            metadata.put(key.clone(), hello.clone());

            // Get the key
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, &hello);

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 0"));
            assert!(buffer.contains("first_sync_overwrites_total 0"));
            assert!(buffer.contains("first_keys 1"));

            // Sync the metadata store
            metadata = metadata.sync().await.unwrap();

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 1"));
            assert!(buffer.contains("first_sync_overwrites_total 0"));
            assert!(buffer.contains("first_keys 1"));

            // Reopen the metadata store
            drop(metadata);
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("second_sync_rewrites_total 0"));
            assert!(buffer.contains("second_sync_overwrites_total 0"));
            assert!(buffer.contains("second_keys 1"));

            // Get the key
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, &hello);

            // Test clearing the metadata store
            metadata.clear();
            let value = metadata.get(&key);
            assert!(value.is_none());

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("second_sync_rewrites_total 0"));
            assert!(buffer.contains("second_sync_overwrites_total 0"));
            assert!(buffer.contains("second_keys 0"));

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_put_returns_previous_value() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg)
                .await
                .unwrap();

            let key = U64::new(42);

            // First put returns None (no previous value)
            let previous = metadata.put(key.clone(), b"first".to_vec());
            assert!(previous.is_none());

            // Second put returns the previous value
            let previous = metadata.put(key.clone(), b"second".to_vec());
            assert_eq!(previous, Some(b"first".to_vec()));

            // Third put returns the previous value
            let previous = metadata.put(key.clone(), b"third".to_vec());
            assert_eq!(previous, Some(b"second".to_vec()));

            // Current value is the latest
            assert_eq!(metadata.get(&key), Some(&b"third".to_vec()));

            // Different key returns None
            let other_key = U64::new(99);
            let previous = metadata.put(other_key.clone(), b"other".to_vec());
            assert!(previous.is_none());

            // Sync and verify persistence
            metadata.sync().await.unwrap();

            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // After restart, put still returns previous value
            let previous = metadata.put(key.clone(), b"fourth".to_vec());
            assert_eq!(previous, Some(b"third".to_vec()));

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_multi_sync() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg)
                .await
                .unwrap();

            // Put a key
            let key = U64::new(42);
            let hello = b"hello".to_vec();
            metadata.put(key.clone(), hello.clone());

            // Sync the metadata store
            metadata = metadata.sync().await.unwrap();

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 1"));
            assert!(buffer.contains("first_sync_overwrites_total 0"));
            assert!(buffer.contains("first_keys 1"));

            // Put an overlapping key and a new key
            let world = b"world".to_vec();
            metadata.put(key.clone(), world.clone());
            let key2 = U64::new(43);
            let foo = b"foo".to_vec();
            metadata.put(key2.clone(), foo.clone());

            // Sync the metadata store
            metadata = metadata.sync().await.unwrap();

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 2"));
            assert!(buffer.contains("first_sync_overwrites_total 0"));
            assert!(buffer.contains("first_keys 2"));

            // Reopen the metadata store
            drop(metadata);
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("second_sync_rewrites_total 0"));
            assert!(buffer.contains("second_sync_overwrites_total 0"));
            assert!(buffer.contains("second_keys 2"));

            // Get the key
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, &world);
            let value = metadata.get(&key2).unwrap();
            assert_eq!(value, &foo);

            // Remove the key
            metadata.remove(&key);

            // Sync the metadata store
            metadata = metadata.sync().await.unwrap();

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("second_sync_rewrites_total 1"));
            assert!(buffer.contains("second_sync_overwrites_total 0"));
            assert!(buffer.contains("second_keys 1"));

            // Reopen the metadata store
            drop(metadata);
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("third"), cfg)
                .await
                .unwrap();

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("third_sync_rewrites_total 0"));
            assert!(buffer.contains("third_sync_overwrites_total 0"));
            assert!(buffer.contains("third_keys 1"));

            // Get the key
            let value = metadata.get(&key);
            assert!(value.is_none());
            let value = metadata.get(&key2).unwrap();
            assert_eq!(value, &foo);

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_recover_corrupted_one() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg)
                .await
                .unwrap();

            // Put a key
            let key = U64::new(42);
            let hello = b"hello".to_vec();
            metadata.put(key.clone(), hello.clone());

            // Sync the metadata store
            metadata = metadata.sync().await.unwrap();

            // Put an overlapping key and a new key
            let world = b"world".to_vec();
            metadata.put(key.clone(), world.clone());
            let key2 = U64::new(43);
            let foo = b"foo".to_vec();
            metadata.put(key2, foo.clone());

            // Sync the metadata store
            metadata.sync().await.unwrap();

            // Corrupt the metadata store
            let (blob, _) = context.open("test", b"left").await.unwrap();
            blob.write_at(0, b"corrupted".to_vec(), WriteOptions::SYNC)
                .await
                .unwrap();

            // Reopen the metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            drop(blob);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Get the key (falls back to non-corrupt)
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, &hello);

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_recovered_buffer_supports_shrinking_rewrite() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
            let key = U64::new(42);
            let hello = b"hello".to_vec();
            metadata.put(key.clone(), hello.clone());
            metadata = metadata.sync().await.unwrap();
            metadata.put(key.clone(), b"world".to_vec());
            metadata.put(U64::new(43), b"foo".to_vec());
            metadata.sync().await.unwrap();

            // Corrupt the newer copy so the next initialization must repair it.
            let (blob, _) = context.open("test", b"left").await.unwrap();
            blob.write_at(0, b"corrupted".to_vec(), WriteOptions::SYNC)
                .await
                .unwrap();

            // The repaired copy must support a shrinking rewrite: a stale tail left behind by
            // recovery would survive the smaller write and poison the next reopen.
            drop(blob);
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg.clone())
                    .await
                    .unwrap();
            assert_eq!(metadata.get(&key).unwrap(), &hello);
            metadata.clear();
            metadata.sync().await.unwrap();

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("third"), cfg)
                .await
                .unwrap();
            assert!(metadata.get(&key).is_none());
            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_recover_corrupted_both() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg)
                .await
                .unwrap();

            // Put a key
            let key = U64::new(42);
            let hello = b"hello".to_vec();
            metadata.put(key.clone(), hello.clone());

            // Sync the metadata store
            metadata = metadata.sync().await.unwrap();

            // Put an overlapping key and a new key
            let world = b"world".to_vec();
            metadata.put(key.clone(), world.clone());
            let key2 = U64::new(43);
            let foo = b"foo".to_vec();
            metadata.put(key2, foo.clone());

            // Sync the metadata store
            metadata.sync().await.unwrap();

            // Corrupt the metadata store
            let (blob, _) = context.open("test", b"left").await.unwrap();
            blob.write_at(0, b"corrupted".to_vec(), WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);
            let (blob, _) = context.open("test", b"right").await.unwrap();
            blob.write_at(0, b"corrupted".to_vec(), WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);

            // Both copies failing validation is impossible under a crash (syncs alternate and
            // drain), so reopening must fail loudly rather than adopt a fresh store.
            for child in ["second", "third"] {
                let cfg = Config {
                    partition: "test".into(),
                    codec_config: ((0..).into(), ()),
                };
                let result = Metadata::<_, U64, Vec<u8>>::init(context.child(child), cfg).await;
                assert!(matches!(result, Err(Error::Corruption(_))));
            }
        });
    }

    #[test_traced]
    fn test_recover_corrupted_truncate() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::init(context.child("first"), cfg).await.unwrap();

            // Put a key
            let key = U64::new(42);
            let hello = b"hello".to_vec();
            metadata.put(key.clone(), hello.clone());

            // Sync the metadata store
            metadata = metadata.sync().await.unwrap();

            // Put an overlapping key and a new key
            let world = b"world".to_vec();
            metadata.put(key.clone(), world.clone());
            let key2 = U64::new(43);
            let foo = b"foo".to_vec();
            metadata.put(key2, foo.clone());

            // Sync the metadata store
            metadata.sync().await.unwrap();

            // Corrupt the metadata store
            let (blob, len) = context.open("test", b"left").await.unwrap();
            blob.resize(len - 8).await.unwrap();
            blob.sync().await.unwrap();

            // Reopen the metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            drop(blob);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Get the key (falls back to non-corrupt)
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, &hello);

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_recover_corrupted_short() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::init(context.child("first"), cfg).await.unwrap();

            // Put a key
            let key = U64::new(42);
            let hello = b"hello".to_vec();
            metadata.put(key.clone(), hello.clone());

            // Sync the metadata store
            metadata = metadata.sync().await.unwrap();

            // Put an overlapping key and a new key
            let world = b"world".to_vec();
            metadata.put(key.clone(), world.clone());
            let key2 = U64::new(43);
            let foo = b"foo".to_vec();
            metadata.put(key2, foo.clone());

            // Sync the metadata store
            metadata.sync().await.unwrap();

            // Corrupt the metadata store
            let (blob, _) = context.open("test", b"left").await.unwrap();
            blob.resize(5).await.unwrap();
            blob.sync().await.unwrap();

            // Reopen the metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            drop(blob);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Get the key (falls back to non-corrupt)
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, &hello);

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_unclean_shutdown() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let key = U64::new(42);
            let hello = b"hello".to_vec();
            {
                // Create a metadata store
                let cfg = Config {
                    partition: "test".into(),
                    codec_config: ((0..).into(), ()),
                };
                let mut metadata = Metadata::init(context.child("first"), cfg).await.unwrap();

                // Put a key
                metadata.put(key.clone(), hello.clone());

                // Drop metadata before sync
            }

            // Reopen the metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Get the key
            let value = metadata.get(&key);
            assert!(value.is_none());

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("second_sync_rewrites_total 0"));
            assert!(buffer.contains("second_sync_overwrites_total 0"));
            assert!(buffer.contains("second_keys 0"));

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    #[should_panic(expected = "usize value is larger than u32")]
    fn test_value_too_big_error() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::init(context.child("storage"), cfg).await.unwrap();

            // Create a value that exceeds u32::MAX bytes
            let value = vec![0u8; (u32::MAX as usize) + 1];
            metadata.put(U64::new(1), value);

            // Assert
            metadata.sync().await.unwrap();
        });
    }

    #[test_traced]
    fn test_delta_writes() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::init(context.child("storage"), cfg).await.unwrap();

            // Put initial keys
            for i in 0..100 {
                metadata.put(U64::new(i), vec![i as u8; 100]);
            }

            // First sync - should write everything to the first blob
            //
            // 100 keys * (8 bytes for key + 1 byte for len + 100 bytes for value) + 8 bytes for version + 4 bytes for checksum
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 1"), "{buffer}");
            assert!(buffer.contains("sync_overwrites_total 0"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 10912"),
                "{buffer}",
            );

            // Modify just one key
            metadata.put(U64::new(51), vec![0xff; 100]);

            // Sync again - should write everything to the second blob
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"), "{buffer}");
            assert!(buffer.contains("sync_overwrites_total 0"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 21824"),
                "{buffer}",
            );

            // Sync again - should write only diff from the first blob
            //
            // 1 byte for len + 100 bytes for value + 8 byte for version + 4 bytes for checksum
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"), "{buffer}");
            assert!(buffer.contains("sync_overwrites_total 1"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 21937"),
                "{buffer}",
            );

            // Sync again - both blobs already contain the latest state
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"), "{buffer}");
            assert!(buffer.contains("sync_overwrites_total 1"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 21937"),
                "{buffer}",
            );

            // Remove a key - should rewrite everything
            //
            // 99 keys * (8 bytes for key + 1 bytes for len + 100 bytes for value) + 8 bytes for version + 4 bytes for checksum
            metadata.remove(&U64::new(51));
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 3"), "{buffer}");
            assert!(buffer.contains("sync_overwrites_total 1"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 32740"),
                "{buffer}"
            );

            // Sync again - should also rewrite
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 4"), "{buffer}");
            assert!(buffer.contains("sync_overwrites_total 1"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 43543"),
                "{buffer}"
            );

            // Modify in-place - should overwrite
            //
            // 1 byte for len + 100 bytes for value + 8 byte for version + 4 bytes for checksum
            metadata.put(U64::new(50), vec![0xff; 100]);
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 4"), "{buffer}");
            assert!(buffer.contains("sync_overwrites_total 2"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 43656"),
                "{buffer}"
            );

            // Clean up
            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_multi_key_overwrites() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();

            // Put initial keys and populate both blobs
            for i in 0..100 {
                metadata.put(U64::new(i), vec![i as u8; 100]);
            }
            metadata = metadata.sync().await.unwrap();
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 2"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 21824"),
                "{buffer}",
            );

            // Modify several keys with same-size values
            for i in [10u64, 11, 12, 50, 98, 99] {
                metadata.put(U64::new(i), vec![0xAA; 100]);
            }

            // Sync writes one delta per modified value.
            //
            // 6 * (1 byte for len + 100 bytes for value) + 8 bytes for version
            // + 4 bytes for checksum.
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 2"), "{buffer}");
            assert!(buffer.contains("first_sync_overwrites_total 1"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 22442"),
                "{buffer}",
            );

            // Sync again - the same deltas propagate to the other blob
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_overwrites_total 2"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 23060"),
                "{buffer}",
            );

            // Sync again - both blobs already contain the latest state
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 2"), "{buffer}");
            assert!(buffer.contains("first_sync_overwrites_total 2"), "{buffer}");
            assert!(
                buffer.contains("runtime_storage_write_bytes_total 23060"),
                "{buffer}",
            );

            // Mix a same-size update with a size-changing update. The overwrite
            // scan updates the encoded buffer for the smaller key before the size change
            // forces a rewrite, which must discard that partial mutation.
            metadata.put(U64::new(20), vec![0xBB; 100]);
            metadata.put(U64::new(30), vec![0xCC; 150]);
            metadata = metadata.sync().await.unwrap();
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 4"), "{buffer}");
            assert!(buffer.contains("first_sync_overwrites_total 2"), "{buffer}");

            // Restart the metadata store
            drop(metadata);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Verify every value survived exactly
            for i in 0..100u64 {
                let expected = match i {
                    10 | 11 | 12 | 50 | 98 | 99 => vec![0xAA; 100],
                    20 => vec![0xBB; 100],
                    30 => vec![0xCC; 150],
                    _ => vec![i as u8; 100],
                };
                assert_eq!(metadata.get(&U64::new(i)).unwrap(), &expected, "key {i}");
            }

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_sync_with_no_changes() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();

            // Put initial data
            metadata = metadata
                .put_sync(U64::new(1), b"hello".to_vec())
                .await
                .unwrap();

            // Sync again with no changes. This still rewrites because only one blob
            // has the new key order.
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"));
            assert!(buffer.contains("sync_overwrites_total 0"));

            // Sync again - both blobs already contain the latest state
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"));
            assert!(buffer.contains("sync_overwrites_total 0"));

            // Sync again - should remain a no-op
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"));
            assert!(buffer.contains("sync_overwrites_total 0"));

            // Restart the metadata store and verify the no-op left durable state
            drop(metadata);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(metadata.get(&U64::new(1)).unwrap(), b"hello");

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_get_mut_marks_modified() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();

            // Put initial data
            metadata = metadata
                .put_sync(U64::new(1), b"hello".to_vec())
                .await
                .unwrap();

            // Sync again to ensure both blobs are populated
            metadata = metadata.sync().await.unwrap();

            // Use get_mut to modify value
            let value = metadata.get_mut(&U64::new(1)).unwrap();
            value[0] = b'H';

            // Sync should detect the modification and do a rewrite (due to recent key_order_changed)
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 2"));
            assert!(buffer.contains("first_sync_overwrites_total 1"));

            // Restart the metadata store
            drop(metadata);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Verify the change persisted
            let value = metadata.get(&U64::new(1)).unwrap();
            assert_eq!(value[0], b'H');

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_mixed_operation_sequences() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();

            let key = U64::new(1);

            // Test: put -> remove -> put same key
            metadata.put(key.clone(), b"first".to_vec());
            metadata.remove(&key);
            metadata = metadata
                .put_sync(key.clone(), b"second".to_vec())
                .await
                .unwrap();
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, b"second");

            // Test: put -> get_mut -> remove -> put
            metadata.put(key.clone(), b"third".to_vec());
            let value = metadata.get_mut(&key).unwrap();
            value[0] = b'T';
            metadata.remove(&key);
            metadata = metadata
                .put_sync(key.clone(), b"fourth".to_vec())
                .await
                .unwrap();
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, b"fourth");

            // Restart the metadata store
            drop(metadata);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Verify the changes persisted
            let value = metadata.get(&key).unwrap();
            assert_eq!(value, b"fourth");

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_overwrite_vs_rewrite() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("storage"), cfg)
                .await
                .unwrap();

            // Set up initial data
            metadata.put(U64::new(1), vec![1; 10]);
            metadata.put(U64::new(2), vec![2; 10]);
            metadata = metadata.sync().await.unwrap();

            // Same size modification before both blobs are populated
            metadata.put(U64::new(1), vec![0xFF; 10]);
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"));
            assert!(buffer.contains("sync_overwrites_total 0"));

            // Let key order stabilize with another sync
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"));
            assert!(buffer.contains("sync_overwrites_total 1"));

            // Same size modification after both blobs are populated - should overwrite
            metadata.put(U64::new(1), vec![0xAA; 10]);
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 2"));
            assert!(buffer.contains("sync_overwrites_total 2"));

            // Different size modification - should rewrite
            metadata.put(U64::new(1), vec![0xFF; 20]);
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 3"));
            assert!(buffer.contains("sync_overwrites_total 2"));

            // Add new key - should rewrite (key order changed)
            metadata.put(U64::new(3), vec![3; 10]);
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 4"));
            assert!(buffer.contains("sync_overwrites_total 2"));

            // Stabilize key order
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 5"));
            assert!(buffer.contains("sync_overwrites_total 2"));

            // Modify existing key with same size - should overwrite after stabilized
            metadata.put(U64::new(2), vec![0xAA; 10]);
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("sync_rewrites_total 5"));
            assert!(buffer.contains("sync_overwrites_total 3"));

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_blob_resize() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();

            // Start with large data
            for i in 0..10 {
                metadata.put(U64::new(i), vec![i as u8; 100]);
            }
            metadata = metadata.sync().await.unwrap();

            // Stabilize key order
            metadata = metadata.sync().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 2"));
            assert!(buffer.contains("first_sync_overwrites_total 0"));

            // Remove most data to make blob smaller
            for i in 1..10 {
                metadata.remove(&U64::new(i));
            }
            metadata = metadata.sync().await.unwrap();

            // Verify the remaining data is still accessible
            let value = metadata.get(&U64::new(0)).unwrap();
            assert_eq!(value.len(), 100);
            assert_eq!(value[0], 0);

            // Check that sync properly handles blob resizing
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 3"));
            assert!(buffer.contains("first_sync_overwrites_total 0"));

            // Restart the metadata store
            drop(metadata);
            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Verify the changes persisted
            let value = metadata.get(&U64::new(0)).unwrap();
            assert_eq!(value.len(), 100);
            assert_eq!(value[0], 0);

            // Verify the removed keys are not present
            for i in 1..10 {
                assert!(metadata.get(&U64::new(i)).is_none());
            }

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_clear_and_repopulate() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();

            // Initial data
            metadata.put(U64::new(1), b"first".to_vec());
            metadata = metadata
                .put_sync(U64::new(2), b"second".to_vec())
                .await
                .unwrap();

            // Clear everything
            metadata.clear();
            metadata = metadata.sync().await.unwrap();

            // Verify empty
            assert!(metadata.get(&U64::new(1)).is_none());
            assert!(metadata.get(&U64::new(2)).is_none());

            // Restart the metadata store
            drop(metadata);
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Verify the changes persisted
            assert!(metadata.get(&U64::new(1)).is_none());
            assert!(metadata.get(&U64::new(2)).is_none());

            // Repopulate with different data
            metadata.put(U64::new(3), b"third".to_vec());
            metadata = metadata
                .put_sync(U64::new(4), b"fourth".to_vec())
                .await
                .unwrap();

            // Verify new data
            assert_eq!(metadata.get(&U64::new(3)).unwrap(), b"third");
            assert_eq!(metadata.get(&U64::new(4)).unwrap(), b"fourth");
            assert!(metadata.get(&U64::new(1)).is_none());
            assert!(metadata.get(&U64::new(2)).is_none());

            metadata.destroy().await.unwrap();
        });
    }

    fn test_metadata_operations_and_restart(num_operations: usize) -> String {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let cfg = Config {
                partition: "test-determinism".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("storage"), cfg.clone())
                    .await
                    .unwrap();

            // Perform a series of deterministic operations
            for i in 0..num_operations {
                let key = U64::new(i as u64);
                let mut value = vec![0u8; 64];
                context.fill_bytes(&mut value);
                metadata.put(key, value);

                // Sync occasionally
                if context.random_bool(0.1) {
                    metadata = metadata.sync().await.unwrap();
                }

                // Update some existing keys
                if context.random_bool(0.1) {
                    let selected_index = context.random_range(0..=i);
                    let update_key = U64::new(selected_index as u64);
                    let mut new_value = vec![0u8; 64];
                    context.fill_bytes(&mut new_value);
                    metadata.put(update_key, new_value);
                }

                // Remove some keys
                if context.random_bool(0.1) {
                    let selected_index = context.random_range(0..=i);
                    let remove_key = U64::new(selected_index as u64);
                    metadata.remove(&remove_key);
                }

                // Use get_mut occasionally
                if context.random_bool(0.1) {
                    let selected_index = context.random_range(0..=i);
                    let mut_key = U64::new(selected_index as u64);
                    if let Some(value) = metadata.get_mut(&mut_key)
                        && !value.is_empty()
                    {
                        value[0] = value[0].wrapping_add(1);
                    }
                }
            }
            metadata = metadata.sync().await.unwrap();

            // Destroy the metadata store
            metadata.destroy().await.unwrap();

            context.auditor().state()
        })
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_determinism() {
        let state1 = test_metadata_operations_and_restart(1_000);
        let state2 = test_metadata_operations_and_restart(1_000);
        assert_eq!(state1, state2);
    }

    #[test_traced]
    fn test_keys_iterator() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("storage"), cfg)
                .await
                .unwrap();

            // Add some keys with different prefixes
            metadata.put(U64::new(0x1000), b"value1".to_vec());
            metadata.put(U64::new(0x1001), b"value2".to_vec());
            metadata.put(U64::new(0x1002), b"value3".to_vec());
            metadata.put(U64::new(0x2000), b"value4".to_vec());
            metadata.put(U64::new(0x2001), b"value5".to_vec());
            metadata.put(U64::new(0x3000), b"value6".to_vec());

            // Test iterating over all keys
            let all_keys: Vec<_> = metadata.keys().cloned().collect();
            assert_eq!(all_keys.len(), 6);
            assert!(all_keys.contains(&U64::new(0x1000)));
            assert!(all_keys.contains(&U64::new(0x3000)));

            // Test iterating with prefix 0x10
            let prefix = hex!("0x00000000000010");
            let prefix_keys: Vec<_> = metadata
                .keys()
                .filter(|k| k.as_ref().starts_with(&prefix))
                .cloned()
                .collect();
            assert_eq!(prefix_keys.len(), 3);
            assert!(prefix_keys.contains(&U64::new(0x1000)));
            assert!(prefix_keys.contains(&U64::new(0x1001)));
            assert!(prefix_keys.contains(&U64::new(0x1002)));
            assert!(!prefix_keys.contains(&U64::new(0x2000)));

            // Test iterating with prefix 0x20
            let prefix = hex!("0x00000000000020");
            let prefix_keys: Vec<_> = metadata
                .keys()
                .filter(|k| k.as_ref().starts_with(&prefix))
                .cloned()
                .collect();
            assert_eq!(prefix_keys.len(), 2);
            assert!(prefix_keys.contains(&U64::new(0x2000)));
            assert!(prefix_keys.contains(&U64::new(0x2001)));

            // Test with non-matching prefix
            let prefix = hex!("0x00000000000040");
            let prefix_keys: Vec<_> = metadata
                .keys()
                .filter(|k| k.as_ref().starts_with(&prefix))
                .cloned()
                .collect();
            assert_eq!(prefix_keys.len(), 0);

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_retain() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a metadata store
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg)
                .await
                .unwrap();

            // Add some keys with different prefixes
            metadata.put(U64::new(0x1000), b"value1".to_vec());
            metadata.put(U64::new(0x1001), b"value2".to_vec());
            metadata.put(U64::new(0x1002), b"value3".to_vec());
            metadata.put(U64::new(0x2000), b"value4".to_vec());
            metadata.put(U64::new(0x2001), b"value5".to_vec());
            metadata.put(U64::new(0x3000), b"value6".to_vec());

            // Check initial metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_keys 6"));

            // Remove keys with prefix 0x10
            let prefix = hex!("0x00000000000010");
            metadata.retain(|k, _| !k.as_ref().starts_with(&prefix));

            // Check metrics after removal
            let buffer = context.encode();
            assert!(buffer.contains("first_keys 3"));

            // Verify remaining keys
            assert!(metadata.get(&U64::new(0x1000)).is_none());
            assert!(metadata.get(&U64::new(0x1001)).is_none());
            assert!(metadata.get(&U64::new(0x1002)).is_none());
            assert!(metadata.get(&U64::new(0x2000)).is_some());
            assert!(metadata.get(&U64::new(0x2001)).is_some());
            assert!(metadata.get(&U64::new(0x3000)).is_some());

            // Sync and reopen to ensure persistence
            metadata.sync().await.unwrap();
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();

            // Verify keys are still removed after restart
            assert!(metadata.get(&U64::new(0x1000)).is_none());
            assert!(metadata.get(&U64::new(0x2000)).is_some());
            assert_eq!(metadata.keys().count(), 3);

            // Remove non-existing prefix
            let prefix = hex!("0x00000000000040");
            metadata.retain(|k, _| !k.as_ref().starts_with(&prefix));

            // Remove all remaining keys
            metadata.retain(|_, _| false);
            assert_eq!(metadata.keys().count(), 0);

            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_bytes_values_reload() {
        // Retained byte fields remain independent of later encoded buffer overwrites
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: (..).into(),
            };
            let first = U64::new(1);
            let second = U64::new(2);
            let mut metadata = Metadata::<_, U64, Bytes>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            metadata.put(first.clone(), Bytes::from(vec![1u8; 8]));
            metadata.put(second.clone(), Bytes::from(vec![2u8; 8]));
            metadata = metadata.sync().await.unwrap();
            drop(metadata);

            // Reload, then overwrite an equal-size value twice to exercise both metadata copies
            let mut metadata =
                Metadata::<_, U64, Bytes>::init(context.child("second"), cfg.clone())
                    .await
                    .unwrap();
            assert_eq!(metadata.get(&first), Some(&Bytes::from(vec![1u8; 8])));
            assert_eq!(metadata.get(&second), Some(&Bytes::from(vec![2u8; 8])));
            metadata.put(first.clone(), Bytes::from(vec![3u8; 8]));
            metadata = metadata.sync().await.unwrap();
            metadata.put(first.clone(), Bytes::from(vec![4u8; 8]));
            metadata = metadata.sync().await.unwrap();

            // A longer value rewrites the blob
            metadata.put(second.clone(), Bytes::from(vec![5u8; 16]));
            metadata = metadata.sync().await.unwrap();
            drop(metadata);

            let metadata = Metadata::<_, U64, Bytes>::init(context.child("third"), cfg)
                .await
                .unwrap();
            assert_eq!(metadata.get(&first), Some(&Bytes::from(vec![4u8; 8])));
            assert_eq!(metadata.get(&second), Some(&Bytes::from(vec![5u8; 16])));
            metadata.destroy().await.unwrap();
        });
    }

    /// A value whose checksum is valid but whose encoding breaks the reader's codec bounds is
    /// reported as corruption.
    #[test_traced]
    fn test_value_outside_codec_bounds() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = |max_len: usize| Config {
                partition: "test".into(),
                codec_config: ((0..=max_len).into(), ()),
            };
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg(64))
                .await
                .unwrap();
            metadata.put(U64::new(1), vec![7; 64]);
            drop(metadata.sync().await.unwrap());

            let result = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg(8)).await;
            assert!(matches!(result, Err(Error::Corruption(_))));
        });
    }
}

mod freezer {
    use commonware_formatting::hex;
    use commonware_macros::{test_group, test_traced};
    use commonware_runtime::{
        Blob, Metrics as _, ReadOptions, Runner, Storage, Supervisor as _, WriteOptions,
        buffer::paged::CacheRef, deterministic,
    };
    use commonware_storage::freezer::*;
    use commonware_utils::{NZU8, NZU16, NZU32, NZUsize, sequence::FixedBytes};
    use rand::{Rng, RngExt as _};
    use std::num::{NonZeroU8, NonZeroU16, NonZeroU32, NonZeroUsize};

    fn test_key(key: &str) -> FixedBytes<64> {
        let mut buf = [0u8; 64];
        let key = key.as_bytes();
        assert!(key.len() <= buf.len());
        buf[..key.len()].copy_from_slice(key);
        FixedBytes::new(buf)
    }

    const DEFAULT_WRITE_BUFFER: usize = 1024;
    const DEFAULT_VALUE_TARGET_SIZE: u64 = 10 * 1024 * 1024;
    const DEFAULT_TABLE_INITIAL_SIZE: u32 = 256;
    const DEFAULT_TABLE_RESIZE_FREQUENCY: NonZeroU8 = NZU8!(4);
    const DEFAULT_TABLE_RESIZE_CHUNK_SIZE: NonZeroU32 = NZU32!(128); // force multiple chunks
    const DEFAULT_TABLE_REPLAY_BUFFER: usize = 64 * 1024; // 64KB
    const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);

    fn test_put_get(compression: Option<u8>) {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the freezer
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: compression,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("storage"),
                cfg.clone(),
                None,
            )
            .await
            .expect("Failed to initialize freezer");

            let key = test_key("testkey");
            let data = 42;

            // Check key doesn't exist
            let value = freezer
                .get(Identifier::Key(&key))
                .await
                .expect("Failed to check key");
            assert!(value.is_none());

            // Put the key-data pair
            let (freezer, _) = freezer
                .put(key.clone(), &data)
                .await
                .expect("Failed to put data");

            // Get the data back
            let value = freezer
                .get(Identifier::Key(&key))
                .await
                .expect("Failed to get data")
                .expect("Data not found");
            assert_eq!(value, data);

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("gets_total 2"), "{}", buffer);
            assert!(buffer.contains("puts_total 1"), "{}", buffer);
            assert!(buffer.contains("unnecessary_reads_total 0"), "{}", buffer);

            // Force a sync
            freezer.sync().await.expect("Failed to sync data");
        });
    }

    #[test_traced]
    fn test_put_get_no_compression() {
        test_put_get(None);
    }

    #[test_traced]
    fn test_put_get_compression() {
        test_put_get(Some(3));
    }

    #[test_traced]
    fn test_has() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the freezer
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            let freezer =
                Freezer::<_, FixedBytes<64>, i32>::init(context.child("storage"), cfg, None)
                    .await
                    .expect("Failed to initialize freezer");

            // Absent key
            let key = test_key("testkey");
            assert!(!freezer.has(&key).await.expect("Failed to check key"));

            // Present key
            let (freezer, _) = freezer
                .put(key.clone(), &42)
                .await
                .expect("Failed to put data");
            assert!(freezer.has(&key).await.expect("Failed to check key"));

            // A different key remains absent
            assert!(
                !freezer
                    .has(&test_key("otherkey"))
                    .await
                    .expect("Failed to check key")
            );

            // Existence checks are counted as has, never as gets
            let buffer = context.encode();
            assert!(buffer.contains("has_total 3"), "{}", buffer);
            assert!(buffer.contains("gets_total 0"), "{}", buffer);
        });
    }

    #[test_traced]
    fn test_multiple_keys() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the freezer
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            let mut freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("storage"),
                cfg.clone(),
                None,
            )
            .await
            .expect("Failed to initialize freezer");

            // Insert multiple keys
            let keys = vec![
                (test_key("key1"), 1),
                (test_key("key2"), 2),
                (test_key("key3"), 3),
                (test_key("key4"), 4),
                (test_key("key5"), 5),
            ];

            for (key, data) in &keys {
                (freezer, _) = freezer
                    .put(key.clone(), data)
                    .await
                    .expect("Failed to put data");
            }

            // Retrieve all keys and verify
            for (key, data) in &keys {
                let retrieved = freezer
                    .get(Identifier::Key(key))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(retrieved, *data);
            }
        });
    }

    #[test_traced]
    fn test_collision_handling() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the freezer with a very small table to force collisions
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: 4, // Very small to force collisions
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            let mut freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("storage"),
                cfg.clone(),
                None,
            )
            .await
            .expect("Failed to initialize freezer");

            // Insert multiple keys that will likely collide
            let keys = vec![
                (test_key("key1"), 1),
                (test_key("key2"), 2),
                (test_key("key3"), 3),
                (test_key("key4"), 4),
                (test_key("key5"), 5),
                (test_key("key6"), 6),
                (test_key("key7"), 7),
                (test_key("key8"), 8),
            ];

            for (key, data) in &keys {
                (freezer, _) = freezer
                    .put(key.clone(), data)
                    .await
                    .expect("Failed to put data");
            }

            // Sync to disk
            let (freezer, _) = freezer.sync().await.expect("Failed to sync");

            // Retrieve all keys and verify they can still be found
            for (key, data) in &keys {
                let retrieved = freezer
                    .get(Identifier::Key(key))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(retrieved, *data);
            }

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("gets_total 8"), "{}", buffer);
            assert!(buffer.contains("unnecessary_reads_total 5"), "{}", buffer);
        });
    }

    #[test_traced]
    fn test_restart() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };

            // Insert data and close the freezer
            let checkpoint = {
                let mut freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .expect("Failed to initialize freezer");

                let keys = vec![
                    (test_key("persist1"), 100),
                    (test_key("persist2"), 200),
                    (test_key("persist3"), 300),
                ];

                for (key, data) in &keys {
                    (freezer, _) = freezer
                        .put(key.clone(), data)
                        .await
                        .expect("Failed to put data");
                }

                freezer.close().await.expect("Failed to close freezer")
            };

            // Reopen and verify data persisted
            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(checkpoint),
                )
                .await
                .expect("Failed to initialize freezer");

                let keys = vec![
                    (test_key("persist1"), 100),
                    (test_key("persist2"), 200),
                    (test_key("persist3"), 300),
                ];

                for (key, data) in &keys {
                    let retrieved = freezer
                        .get(Identifier::Key(key))
                        .await
                        .expect("Failed to get data")
                        .expect("Data not found");
                    assert_eq!(retrieved, *data);
                }
            }
        });
    }

    #[test_traced]
    fn test_crash_consistency() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };

            // First, create some committed data and close the freezer
            let checkpoint = {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .expect("Failed to initialize freezer");

                let (freezer, _) = freezer
                    .put(test_key("committed1"), &1)
                    .await
                    .expect("Failed to put data");
                let (freezer, _) = freezer
                    .put(test_key("committed2"), &2)
                    .await
                    .expect("Failed to put data");

                // Sync to ensure data is committed
                let (freezer, _) = freezer.sync().await.expect("Failed to sync");

                // Add more data but don't sync (simulating crash)
                let (freezer, _) = freezer
                    .put(test_key("uncommitted1"), &3)
                    .await
                    .expect("Failed to put data");
                let (freezer, _) = freezer
                    .put(test_key("uncommitted2"), &4)
                    .await
                    .expect("Failed to put data");

                // Close without syncing to simulate crash
                freezer.close().await.expect("Failed to close")
            };

            // Reopen and verify only committed data is present
            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(checkpoint),
                )
                .await
                .expect("Failed to initialize freezer");

                // Committed data should be present
                assert_eq!(
                    freezer
                        .get(Identifier::Key(&test_key("committed1")))
                        .await
                        .unwrap(),
                    Some(1)
                );
                assert_eq!(
                    freezer
                        .get(Identifier::Key(&test_key("committed2")))
                        .await
                        .unwrap(),
                    Some(2)
                );

                // Uncommitted data might or might not be present depending on implementation
                // But if present, it should be correct
                if let Some(val) = freezer
                    .get(Identifier::Key(&test_key("uncommitted1")))
                    .await
                    .unwrap()
                {
                    assert_eq!(val, 3);
                }
                if let Some(val) = freezer
                    .get(Identifier::Key(&test_key("uncommitted2")))
                    .await
                    .unwrap()
                {
                    assert_eq!(val, 4);
                }
            }
        });
    }

    #[test_traced]
    fn test_destroy() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the freezer
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .expect("Failed to initialize freezer");

                let (freezer, _) = freezer
                    .put(test_key("destroy1"), &1)
                    .await
                    .expect("Failed to put data");
                let (freezer, _) = freezer
                    .put(test_key("destroy2"), &2)
                    .await
                    .expect("Failed to put data");

                // Destroy the freezer
                freezer.destroy().await.expect("Failed to destroy freezer");
            }

            // Try to create a new freezer - it should be empty
            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("second"),
                    cfg.clone(),
                    None,
                )
                .await
                .expect("Failed to initialize freezer");

                // Should not find any data
                assert!(
                    freezer
                        .get(Identifier::Key(&test_key("destroy1")))
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(
                    freezer
                        .get(Identifier::Key(&test_key("destroy2")))
                        .await
                        .unwrap()
                        .is_none()
                );
            }
        });
    }

    #[test_traced]
    fn test_partial_table_entry_write() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the freezer
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            let checkpoint = {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .expect("Failed to initialize freezer");

                let (freezer, _) = freezer.put(test_key("key1"), &42).await.unwrap();
                let (freezer, _) = freezer.sync().await.unwrap();
                freezer.close().await.unwrap()
            };

            // Corrupt the table by writing partial entry
            {
                let (blob, _) = context.open(&cfg.table_partition, b"table").await.unwrap();
                // Write incomplete table entry (only 10 bytes instead of 24)
                blob.write_at(0, vec![0xFF; 10], WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reopen and verify it handles the corruption
            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(checkpoint),
                )
                .await
                .expect("Failed to initialize freezer");

                // The key should still be retrievable from journal if table is corrupted
                // but the table entry is zeroed out
                let result = freezer
                    .get(Identifier::Key(&test_key("key1")))
                    .await
                    .unwrap();
                assert!(result.is_none() || result == Some(42));
            }
        });
    }

    #[test_traced]
    fn test_table_entry_invalid_crc() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };

            // Create freezer with data
            let checkpoint = {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .expect("Failed to initialize freezer");

                let (freezer, _) = freezer.put(test_key("key1"), &42).await.unwrap();
                let (freezer, _) = freezer.sync().await.unwrap();
                freezer.close().await.unwrap()
            };

            // Corrupt the CRC in the index entry
            {
                let (blob, _) = context.open(&cfg.table_partition, b"table").await.unwrap();
                // Read the first entry
                let entry_data = blob.read_at(0, 24, ReadOptions::default()).await.unwrap();
                let mut corrupted = entry_data.coalesce();
                // Corrupt the CRC (last 4 bytes of the entry)
                corrupted.as_mut()[20] ^= 0xFF;
                blob.write_at(0, corrupted, WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reopen and verify it handles invalid CRC
            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(checkpoint),
                )
                .await
                .expect("Failed to initialize freezer");

                // With invalid CRC, the entry should be treated as invalid
                let result = freezer
                    .get(Identifier::Key(&test_key("key1")))
                    .await
                    .unwrap();
                // The freezer should still work but may not find the key due to invalid table entry
                assert!(result.is_none() || result == Some(42));
            }
        });
    }

    #[test_traced]
    fn test_table_extra_bytes() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };

            // Create freezer with data
            let checkpoint = {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .expect("Failed to initialize freezer");

                let (freezer, _) = freezer.put(test_key("key1"), &42).await.unwrap();
                let (freezer, _) = freezer.sync().await.unwrap();
                freezer.close().await.unwrap()
            };

            // Add extra bytes to the table blob
            {
                let (blob, size) = context.open(&cfg.table_partition, b"table").await.unwrap();
                // Append garbage data
                blob.write_at(size, hex!("0xdeadbeef").to_vec(), WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reopen and verify it handles extra bytes gracefully
            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("second"),
                    cfg.clone(),
                    Some(checkpoint),
                )
                .await
                .expect("Failed to initialize freezer");

                // Should still be able to read the key
                assert_eq!(
                    freezer
                        .get(Identifier::Key(&test_key("key1")))
                        .await
                        .unwrap(),
                    Some(42)
                );

                // And write new data
                let (freezer, _) = freezer.put(test_key("key2"), &43).await.unwrap();
                assert_eq!(
                    freezer
                        .get(Identifier::Key(&test_key("key2")))
                        .await
                        .unwrap(),
                    Some(43)
                );
            }
        });
    }

    #[test_traced]
    fn test_indexing_across_resizes() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the freezer
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: 2, // Very small initial size to force multiple resizes
                table_resize_frequency: NZU8!(2), // Resize after 2 items per entry
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            let mut freezer =
                Freezer::<_, FixedBytes<64>, i32>::init(context.child("first"), cfg.clone(), None)
                    .await
                    .expect("Failed to initialize freezer");

            // Insert many keys to force multiple table resizes
            // Table will grow from 2 -> 4 -> 8 -> 16 -> 32 -> 64 -> 128 -> 256 -> 512 -> 1024
            let mut keys = Vec::new();
            for i in 0..1000 {
                let key = test_key(&format!("key{i}"));
                keys.push((key.clone(), i));

                // Force sync to ensure resize occurs ASAP
                (freezer, _) = freezer.put(key, &i).await.expect("Failed to put data");
                (freezer, _) = freezer.sync().await.expect("Failed to sync");
            }

            // Verify all keys can still be found after multiple resizes
            for (key, value) in &keys {
                let retrieved = freezer
                    .get(Identifier::Key(key))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(retrieved, *value, "Value mismatch for key after resizes");
            }

            // Verify metrics show resize operations occurred. Must be checked
            // before closing: dropping the freezer drops its Registered metric
            // handles, which unregisters the metrics.
            let buffer = context.encode();
            assert!(buffer.contains("first_resizes_total 8"), "{}", buffer);

            // Close and reopen to verify persistence
            let checkpoint = freezer.close().await.expect("Failed to close");
            let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("second"),
                cfg.clone(),
                Some(checkpoint),
            )
            .await
            .expect("Failed to reinitialize freezer");

            // Verify all keys can still be found after restart
            for (key, value) in &keys {
                let retrieved = freezer
                    .get(Identifier::Key(key))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(retrieved, *value, "Value mismatch for key after restart");
            }
        });
    }

    fn test_operations_and_restart(num_keys: usize) -> String {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: 128, // Force multiple journal sections
                table_partition: "test-table".into(),
                table_initial_size: 8, // Small table to force collisions
                table_resize_frequency: NZU8!(2), // Force resize frequently
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            let mut freezer = Freezer::<_, FixedBytes<96>, FixedBytes<256>>::init(
                context.child("init").with_attribute("index", 1),
                cfg.clone(),
                None,
            )
            .await
            .expect("Failed to initialize freezer");

            // Generate and insert random key-value pairs
            let mut pairs = Vec::new();

            for _ in 0..num_keys {
                // Generate random key
                let mut key = [0u8; 96];
                context.fill_bytes(&mut key);
                let key = FixedBytes::<96>::new(key);

                // Generate random value
                let mut value = [0u8; 256];
                context.fill_bytes(&mut value);
                let value = FixedBytes::<256>::new(value);

                // Store the key-value pair
                (freezer, _) = freezer
                    .put(key.clone(), &value)
                    .await
                    .expect("Failed to put data");
                pairs.push((key, value));

                // Randomly sync to test resizing
                if context.random_bool(0.1) {
                    (freezer, _) = freezer.sync().await.expect("Failed to sync");
                }
            }

            // Sync data
            (freezer, _) = freezer.sync().await.expect("Failed to sync");

            // Verify all pairs can be retrieved
            for (key, value) in &pairs {
                let retrieved = freezer
                    .get(Identifier::Key(key))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, value);
            }

            // Test get() on all keys
            for (key, _) in &pairs {
                assert!(
                    freezer
                        .get(Identifier::Key(key))
                        .await
                        .expect("Failed to check key")
                        .is_some()
                );
            }

            // Check some non-existent keys
            for _ in 0..10 {
                let mut key = [0u8; 96];
                context.fill_bytes(&mut key);
                let key = FixedBytes::<96>::new(key);
                assert!(
                    freezer
                        .get(Identifier::Key(&key))
                        .await
                        .expect("Failed to check key")
                        .is_none()
                );
            }

            // Close the freezer
            let checkpoint = freezer.close().await.expect("Failed to close freezer");

            // Reopen the freezer
            let mut freezer = Freezer::<_, FixedBytes<96>, FixedBytes<256>>::init(
                context.child("init").with_attribute("index", 2),
                cfg.clone(),
                Some(checkpoint),
            )
            .await
            .expect("Failed to initialize freezer");

            // Verify all pairs are still there after restart
            for (key, value) in &pairs {
                let retrieved = freezer
                    .get(Identifier::Key(key))
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, value);
            }

            // Add more pairs after restart to test collision handling
            for _ in 0..20 {
                let mut key = [0u8; 96];
                context.fill_bytes(&mut key);
                let key = FixedBytes::<96>::new(key);

                let mut value = [0u8; 256];
                context.fill_bytes(&mut value);
                let value = FixedBytes::<256>::new(value);

                (freezer, _) = freezer.put(key, &value).await.expect("Failed to put data");
            }

            // Multiple syncs to test epoch progression
            for _ in 0..3 {
                (freezer, _) = freezer.sync().await.expect("Failed to sync");

                // Add a few more entries between syncs
                for _ in 0..5 {
                    let mut key = [0u8; 96];
                    context.fill_bytes(&mut key);
                    let key = FixedBytes::<96>::new(key);

                    let mut value = [0u8; 256];
                    context.fill_bytes(&mut value);
                    let value = FixedBytes::<256>::new(value);

                    (freezer, _) = freezer.put(key, &value).await.expect("Failed to put data");
                }
            }

            // Final sync
            freezer.sync().await.expect("Failed to sync");

            // Return the auditor state for comparison
            context.auditor().state()
        })
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_determinism() {
        let state1 = test_operations_and_restart(1_000);
        let state2 = test_operations_and_restart(1_000);
        assert_eq!(state1, state2);
    }

    #[test_traced]
    fn test_put_multiple_updates() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the freezer
            let cfg = Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                value_target_size: DEFAULT_VALUE_TARGET_SIZE,
                table_partition: "test-table".into(),
                table_initial_size: DEFAULT_TABLE_INITIAL_SIZE,
                table_resize_frequency: DEFAULT_TABLE_RESIZE_FREQUENCY,
                table_resize_chunk_size: DEFAULT_TABLE_RESIZE_CHUNK_SIZE,
                table_replay_buffer: NZUsize!(DEFAULT_TABLE_REPLAY_BUFFER),
                codec_config: (),
            };
            let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("storage"),
                cfg.clone(),
                None,
            )
            .await
            .expect("Failed to initialize freezer");

            let key = test_key("key1");

            let (freezer, _) = freezer
                .put(key.clone(), &1)
                .await
                .expect("Failed to put data");
            let (freezer, _) = freezer
                .put(key.clone(), &2)
                .await
                .expect("Failed to put data");
            let (freezer, _) = freezer.sync().await.expect("Failed to sync");
            assert_eq!(
                freezer
                    .get(Identifier::Key(&key))
                    .await
                    .expect("Failed to get data")
                    .unwrap(),
                2
            );
        });
    }
}

mod cache {
    use commonware_macros::{test_group, test_traced};
    use commonware_runtime::{
        Metrics as _, Runner, Supervisor as _, buffer::paged::CacheRef, deterministic,
        mocks::RecordingContext, telemetry::metrics::has_metric_value,
    };
    use commonware_storage::{cache::*, journal::Error as JournalError};
    use commonware_utils::{NZU16, NZU64, NZUsize};
    use rand::RngExt as _;
    use std::{
        collections::BTreeMap,
        num::{NonZeroU16, NonZeroUsize},
    };

    const DEFAULT_ITEMS_PER_BLOB: u64 = 65536;
    const DEFAULT_WRITE_BUFFER: usize = 1024;
    const DEFAULT_REPLAY_BUFFER: usize = 4096;
    const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);

    #[test_traced]
    fn test_cache_compression_then_none() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the cache
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: Some(3),
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize cache");

            // Put the data
            let index = 1u64;
            let data = 1;
            cache = cache.put(index, data).await.expect("Failed to put data");

            // Sync and drop the cache
            cache.sync().await.expect("Failed to sync cache");

            // Initialize the cache again without compression
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let result = Cache::<_, i32>::init(context.child("second"), cfg.clone()).await;
            assert!(matches!(result, Err(JournalError::Codec(_))));
        });
    }

    #[test_traced]
    fn test_cache_prune() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initialize the cache
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(1), // no mask - each item is its own section
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize cache");

            // Insert multiple items across different sections
            let items = vec![(1u64, 1), (2u64, 2), (3u64, 3), (4u64, 4), (5u64, 5)];
            for (index, data) in &items {
                cache = cache.put(*index, *data).await.expect("Failed to put data");
            }
            assert_eq!(cache.first(), Some(1));

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 5));

            // Prune sections less than 3
            cache = cache.prune(3).await.expect("Failed to prune");

            // Ensure items 1 and 2 are no longer present
            for (index, data) in items {
                let retrieved = cache.get(index).await.expect("Failed to get data");
                if index < 3 {
                    assert!(retrieved.is_none());
                } else {
                    assert_eq!(retrieved.expect("Data not found"), data);
                }
            }
            assert_eq!(cache.first(), Some(3));

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", 3));

            // Try to prune older section
            cache = cache.prune(2).await.expect("Failed to prune");
            assert_eq!(cache.first(), Some(3));

            // Try to prune current section again
            cache = cache.prune(3).await.expect("Failed to prune");
            assert_eq!(cache.first(), Some(3));

            // A put below the prune floor is satisfied without storing
            let cache = cache.put(1, 1).await.expect("Failed to put below floor");
            assert_eq!(cache.get(1).await.expect("Failed to get data"), None);
            assert!(!cache.has(1));

            // put_sync below the prune floor skips the sync
            let cache = cache
                .put_sync(1, 1)
                .await
                .expect("Failed to put_sync below floor");
            assert_eq!(cache.get(1).await.expect("Failed to get data"), None);
        });
    }

    fn test_cache_restart(num_items: usize) -> String {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            // Initialize the cache
            let items_per_blob = 256u64;
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(items_per_blob),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(
                context.child("init").with_attribute("index", 1),
                cfg.clone(),
            )
            .await
            .expect("Failed to initialize cache");

            // Insert multiple items
            let mut items = BTreeMap::new();
            while items.len() < num_items {
                let index = items.len() as u64;
                let mut data = [0u8; 1024];
                context.fill(&mut data);
                items.insert(index, data);

                cache = cache.put(index, data).await.expect("Failed to put data");
            }

            // Ensure all items can be retrieved
            for (index, data) in &items {
                let retrieved = cache
                    .get(*index)
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(retrieved, *data);
            }

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(&buffer, "items_tracked", num_items));

            // Sync and drop the cache
            cache.sync().await.expect("Failed to sync cache");

            // Reinitialize the cache
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(items_per_blob),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::<_, [u8; 1024]>::init(
                context.child("init").with_attribute("index", 2),
                cfg.clone(),
            )
            .await
            .expect("Failed to initialize cache");

            // Ensure all items can be retrieved
            for (index, data) in &items {
                let retrieved = cache
                    .get(*index)
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(&retrieved, data);
            }

            // Prune first half
            let min = (items.len() / 2) as u64;
            cache = cache.prune(min).await.expect("Failed to prune");

            // Ensure all items can be retrieved that haven't been pruned
            let min = (min / items_per_blob) * items_per_blob;
            let mut removed = 0;
            for (index, data) in items {
                if index >= min {
                    let retrieved = cache
                        .get(index)
                        .await
                        .expect("Failed to get data")
                        .expect("Data not found");
                    assert_eq!(retrieved, data);
                } else {
                    let retrieved = cache.get(index).await.expect("Failed to get data");
                    assert!(retrieved.is_none());
                    removed += 1;
                }
            }

            // Check metrics
            let buffer = context.encode();
            assert!(has_metric_value(
                &buffer,
                "items_tracked",
                num_items - removed
            ));

            context.auditor().state()
        })
    }

    #[test_traced]
    fn test_cache_clean_restart_reads_journal_once() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let config = || Config {
                partition: "clean-restart-single-pass".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(256),
                replay_buffer: NZUsize!(1024),
                items_per_blob: NZU64!(64),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(10)),
            };

            let mut cache = Cache::<_, u64>::init(context.child("seed"), config())
                .await
                .expect("failed to initialize cache");
            for index in 0..15 {
                cache = cache.put(index, index).await.expect("failed to put");
            }
            cache = cache.sync().await.expect("failed to sync");
            drop(cache);

            recordings.clear();
            let cache = Cache::<_, u64>::init(context.child("reopen"), config())
                .await
                .expect("failed to reopen cache");
            for index in 0..15 {
                assert!(cache.has(index));
            }

            // The 150 logical bytes occupy three pages. Writer construction reads the tail page,
            // then one replay prefetch validates and decodes all three pages.
            assert_eq!(recordings.snapshot().reads.len(), 2);
        });
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_cache_many_items_and_restart() {
        test_cache_restart(100_000);
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_determinism() {
        let state1 = test_cache_restart(5_000);
        let state2 = test_cache_restart(5_000);
        assert_eq!(state1, state2);
    }

    #[test_traced]
    fn test_cache_next_gap() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize cache");

            // Check first
            assert_eq!(cache.first(), None);

            // Insert values with gaps
            cache = cache.put(1, 1).await.unwrap();
            cache = cache.put(10, 10).await.unwrap();
            cache = cache.put(11, 11).await.unwrap();
            cache = cache.put(14, 14).await.unwrap();

            // Check gaps
            let (current_end, start_next) = cache.next_gap(0);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(1));
            assert_eq!(cache.first(), Some(1));

            let (current_end, start_next) = cache.next_gap(1);
            assert_eq!(current_end, Some(1));
            assert_eq!(start_next, Some(10));

            let (current_end, start_next) = cache.next_gap(10);
            assert_eq!(current_end, Some(11));
            assert_eq!(start_next, Some(14));

            let (current_end, start_next) = cache.next_gap(11);
            assert_eq!(current_end, Some(11));
            assert_eq!(start_next, Some(14));

            let (current_end, start_next) = cache.next_gap(12);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(14));

            let (current_end, start_next) = cache.next_gap(14);
            assert_eq!(current_end, Some(14));
            assert!(start_next.is_none());
        });
    }

    #[test_traced]
    fn test_cache_missing_items() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize cache");

            // Test 1: Empty cache - should return no items
            assert_eq!(cache.first(), None);
            assert_eq!(cache.missing_items(0, 5), Vec::<u64>::new());
            assert_eq!(cache.missing_items(100, 10), Vec::<u64>::new());

            // Test 2: Insert values with gaps
            cache = cache.put(1, 1).await.unwrap();
            cache = cache.put(2, 2).await.unwrap();
            cache = cache.put(5, 5).await.unwrap();
            cache = cache.put(6, 6).await.unwrap();
            cache = cache.put(10, 10).await.unwrap();

            // Test 3: Find missing items from the beginning
            assert_eq!(cache.missing_items(0, 5), vec![0, 3, 4, 7, 8]);
            assert_eq!(cache.missing_items(0, 6), vec![0, 3, 4, 7, 8, 9]);
            assert_eq!(cache.missing_items(0, 7), vec![0, 3, 4, 7, 8, 9]);

            // Test 4: Find missing items from within a gap
            assert_eq!(cache.missing_items(3, 3), vec![3, 4, 7]);
            assert_eq!(cache.missing_items(4, 2), vec![4, 7]);

            // Test 5: Find missing items from within a range
            assert_eq!(cache.missing_items(1, 3), vec![3, 4, 7]);
            assert_eq!(cache.missing_items(2, 4), vec![3, 4, 7, 8]);
            assert_eq!(cache.missing_items(5, 2), vec![7, 8]);

            // Test 6: Find missing items after the last range (no more gaps)
            assert_eq!(cache.missing_items(11, 5), Vec::<u64>::new());
            assert_eq!(cache.missing_items(100, 10), Vec::<u64>::new());

            // Test 7: Large gap scenario
            cache = cache.put(1000, 1000).await.unwrap();

            // Gap between 10 and 1000
            let items = cache.missing_items(11, 10);
            assert_eq!(items, vec![11, 12, 13, 14, 15, 16, 17, 18, 19, 20]);

            // Request more items than available in gap
            let items = cache.missing_items(990, 15);
            assert_eq!(
                items,
                vec![990, 991, 992, 993, 994, 995, 996, 997, 998, 999]
            );

            // Test 8: After syncing (data should remain consistent)
            cache = cache.sync().await.unwrap();
            assert_eq!(cache.missing_items(0, 5), vec![0, 3, 4, 7, 8]);
            assert_eq!(cache.missing_items(3, 3), vec![3, 4, 7]);

            // Test 9: Cross-section boundary scenario
            cache = cache.put(DEFAULT_ITEMS_PER_BLOB - 1, 99).await.unwrap();
            cache = cache.put(DEFAULT_ITEMS_PER_BLOB + 1, 101).await.unwrap();

            // Find missing items across section boundary
            let items = cache.missing_items(DEFAULT_ITEMS_PER_BLOB - 2, 5);
            assert_eq!(
                items,
                vec![DEFAULT_ITEMS_PER_BLOB - 2, DEFAULT_ITEMS_PER_BLOB]
            );
        });
    }

    #[test_traced]
    fn test_cache_intervals_after_restart() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };

            // Insert data and sync
            {
                let mut cache = Cache::init(context.child("first"), cfg.clone())
                    .await
                    .expect("Failed to initialize cache");

                cache = cache.put(0, 0).await.expect("Failed to put data");
                cache = cache.put(100, 100).await.expect("Failed to put data");
                cache = cache.put(1000, 1000).await.expect("Failed to put data");

                cache.sync().await.expect("Failed to sync cache");
            }

            // Reopen and verify intervals are preserved
            {
                let cache = Cache::<_, i32>::init(context.child("second"), cfg.clone())
                    .await
                    .expect("Failed to initialize cache");

                // Check gaps are preserved
                let (current_end, start_next) = cache.next_gap(0);
                assert_eq!(current_end, Some(0));
                assert_eq!(start_next, Some(100));

                let (current_end, start_next) = cache.next_gap(100);
                assert_eq!(current_end, Some(100));
                assert_eq!(start_next, Some(1000));

                // Check missing items
                let items = cache.missing_items(1, 5);
                assert_eq!(items, vec![1, 2, 3, 4, 5]);
            }
        });
    }

    #[test_traced]
    fn test_cache_intervals_with_pruning() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(100), // Smaller sections for easier testing
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize cache");

            // Insert values across multiple sections
            cache = cache.put(50, 50).await.unwrap();
            cache = cache.put(150, 150).await.unwrap();
            cache = cache.put(250, 250).await.unwrap();
            cache = cache.put(350, 350).await.unwrap();

            // Check gaps before pruning
            let (current_end, start_next) = cache.next_gap(0);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(50));

            // Prune sections less than 200
            cache = cache.prune(200).await.expect("Failed to prune");

            // Check that pruned indices are not accessible
            assert!(!cache.has(50));
            assert!(!cache.has(150));

            // Check gaps after pruning - should not include pruned ranges
            let (current_end, start_next) = cache.next_gap(200);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(250));

            // Missing items should not include pruned ranges
            let items = cache.missing_items(200, 5);
            assert_eq!(items, vec![200, 201, 202, 203, 204]);

            // Verify remaining data is still accessible
            assert!(cache.has(250));
            assert!(cache.has(350));
            assert_eq!(cache.get(250).await.unwrap(), Some(250));
            assert_eq!(cache.get(350).await.unwrap(), Some(350));
        });
    }

    #[test_traced]
    fn test_cache_sparse_indices() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(100), // Smaller sections for testing
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize cache");

            // Insert sparse values
            let indices = vec![
                (0u64, 0),
                (99u64, 99),   // End of first section
                (100u64, 100), // Start of second section
                (500u64, 500), // Start of sixth section
            ];

            for (index, value) in &indices {
                cache = cache.put(*index, *value).await.expect("Failed to put data");
            }

            // Check that intermediate indices don't exist
            assert!(!cache.has(1));
            assert!(!cache.has(50));
            assert!(!cache.has(101));
            assert!(!cache.has(499));

            // Verify gap detection works correctly
            let (current_end, start_next) = cache.next_gap(50);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(99));

            let (current_end, start_next) = cache.next_gap(99);
            assert_eq!(current_end, Some(100));
            assert_eq!(start_next, Some(500));

            // Sync and verify
            cache = cache.sync().await.expect("Failed to sync");

            for (index, value) in &indices {
                let retrieved = cache
                    .get(*index)
                    .await
                    .expect("Failed to get data")
                    .expect("Data not found");
                assert_eq!(retrieved, *value);
            }
        });
    }

    #[test_traced]
    fn test_cache_intervals_edge_cases() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize cache");

            // Test edge case: single item
            cache = cache.put(42, 42).await.unwrap();

            let (current_end, start_next) = cache.next_gap(42);
            assert_eq!(current_end, Some(42));
            assert!(start_next.is_none());

            let (current_end, start_next) = cache.next_gap(41);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(42));

            let (current_end, start_next) = cache.next_gap(43);
            assert!(current_end.is_none());
            assert!(start_next.is_none());

            // Test edge case: consecutive items
            cache = cache.put(43, 43).await.unwrap();
            cache = cache.put(44, 44).await.unwrap();

            let (current_end, start_next) = cache.next_gap(42);
            assert_eq!(current_end, Some(44));
            assert!(start_next.is_none());

            // Test edge case: boundary values
            cache = cache.put(u64::MAX - 1, 999).await.unwrap();

            let (current_end, start_next) = cache.next_gap(u64::MAX - 2);
            assert!(current_end.is_none());
            assert_eq!(start_next, Some(u64::MAX - 1));

            let (current_end, start_next) = cache.next_gap(u64::MAX - 1);
            assert_eq!(current_end, Some(u64::MAX - 1));
            assert!(start_next.is_none());
        });
    }

    #[test_traced]
    fn test_cache_intervals_duplicate_inserts() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(DEFAULT_WRITE_BUFFER),
                replay_buffer: NZUsize!(DEFAULT_REPLAY_BUFFER),
                items_per_blob: NZU64!(DEFAULT_ITEMS_PER_BLOB),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };
            let mut cache = Cache::init(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize cache");

            // Insert initial value
            cache = cache.put(10, 10).await.unwrap();
            assert!(cache.has(10));
            assert_eq!(cache.get(10).await.unwrap(), Some(10));

            // Try to insert duplicate - should be no-op
            cache = cache.put(10, 20).await.unwrap();
            assert!(cache.has(10));
            assert_eq!(cache.get(10).await.unwrap(), Some(10)); // Should still be original value

            // Verify intervals are correct
            let (current_end, start_next) = cache.next_gap(10);
            assert_eq!(current_end, Some(10));
            assert!(start_next.is_none());

            // Insert adjacent values
            cache = cache.put(9, 9).await.unwrap();
            cache = cache.put(11, 11).await.unwrap();

            // Verify intervals updated correctly
            let (current_end, start_next) = cache.next_gap(9);
            assert_eq!(current_end, Some(11));
            assert!(start_next.is_none());
        });
    }
}

mod rmap {
    use commonware_storage::rmap::*;

    #[test]
    fn test_new() {
        let map = RMap::new();
        assert_eq!(map.iter().count(), 0);
    }

    #[test]
    fn test_insert_empty() {
        let mut map = RMap::new();
        map.insert(5);
        assert_eq!(map.get(5), Some((5, 5)));
        assert_eq!(map.iter().collect::<Vec<_>>(), vec![(&5, &5)]);
    }

    #[test]
    fn test_insert_isolated() {
        let mut map = RMap::new();
        map.insert(5);
        map.insert(10);
        assert_eq!(map.get(5), Some((5, 5)));
        assert_eq!(map.get(10), Some((10, 10)));
        assert_eq!(map.iter().collect::<Vec<_>>(), vec![(&5, &5), (&10, &10)]);
    }

    #[test]
    fn test_insert_covered() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3); // Range is 1-3
        map.insert(2); // Insert value already covered
        assert_eq!(map.get(1), Some((1, 3)));
        assert_eq!(map.get(2), Some((1, 3)));
        assert_eq!(map.get(3), Some((1, 3)));
        assert_eq!(map.iter().count(), 1);
        assert_eq!(map.iter().next(), Some((&1, &3)));
    }

    #[test]
    fn test_insert_adjacent_end() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2); // Range is 1-2
        map.insert(3); // Adjacent to end
        assert_eq!(map.get(1), Some((1, 3)));
        assert_eq!(map.get(3), Some((1, 3)));
        assert_eq!(map.iter().next(), Some((&1, &3)));
    }

    #[test]
    fn test_insert_adjacent_start() {
        let mut map = RMap::new();
        map.insert(2);
        map.insert(3); // Range is 2-3
        map.insert(1); // Adjacent to start
        assert_eq!(map.get(1), Some((1, 3)));
        assert_eq!(map.get(3), Some((1, 3)));
        assert_eq!(map.iter().next(), Some((&1, &3)));
    }

    #[test]
    fn test_insert_bridge_ranges() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        assert_eq!(map.get(1), Some((1, 2)));
        map.insert(5);
        map.insert(6);
        assert_eq!(map.get(5), Some((5, 6)));
        // Current: (1,2), (5,6)
        map.insert(3); // Insert 3, should become (1,3), (5,6)
        assert_eq!(map.get(1), Some((1, 3)));
        assert_eq!(map.get(2), Some((1, 3)));
        assert_eq!(map.get(3), Some((1, 3)));
        assert_eq!(map.get(5), Some((5, 6)));
        assert_eq!(map.iter().collect::<Vec<_>>(), vec![(&1, &3), (&5, &6)]);

        map.insert(4); // Insert 4, should bridge to (1,6)
        assert_eq!(map.get(1), Some((1, 6)));
        assert_eq!(map.get(3), Some((1, 6)));
        assert_eq!(map.get(4), Some((1, 6)));
        assert_eq!(map.get(6), Some((1, 6)));
        assert_eq!(map.iter().count(), 1);
        assert_eq!(map.iter().next(), Some((&1, &6)));
    }

    #[test]
    fn test_insert_complex_merging_and_ordering() {
        let mut map = RMap::new();
        map.insert(10); // (10,10)
        map.insert(12); // (10,10), (12,12)
        map.insert(11); // (10,12)
        assert_eq!(map.get(10), Some((10, 12)));
        assert_eq!(map.get(11), Some((10, 12)));
        assert_eq!(map.get(12), Some((10, 12)));

        map.insert(15); // (10,12), (15,15)
        map.insert(13); // (10,13), (15,15)
        assert_eq!(map.get(13), Some((10, 13)));
        assert_eq!(map.get(12), Some((10, 13)));
        assert_eq!(map.get(15), Some((15, 15)));

        map.insert(14); // (10,15)
        assert_eq!(map.get(10), Some((10, 15)));
        assert_eq!(map.get(14), Some((10, 15)));
        assert_eq!(map.get(15), Some((10, 15)));
        assert_eq!(map.iter().count(), 1);
        assert_eq!(map.iter().next(), Some((&10, &15)));

        map.insert(5); // (5,5), (10,15)
        map.insert(7); // (5,5), (7,7), (10,15)
        map.insert(6); // (5,7), (10,15)
        assert_eq!(map.get(5), Some((5, 7)));
        assert_eq!(map.get(6), Some((5, 7)));
        assert_eq!(map.get(7), Some((5, 7)));
        assert_eq!(map.iter().collect::<Vec<_>>(), vec![(&5, &7), (&10, &15)]);

        map.insert(9); // (5,7), (9,9), (10,15) -> should become (5,7), (9,15)
        assert_eq!(map.get(9), Some((9, 15)));
        assert_eq!(map.get(10), Some((9, 15)));
        assert_eq!(map.iter().collect::<Vec<_>>(), vec![(&5, &7), (&9, &15)]);

        map.insert(8); // (5,15)
        assert_eq!(map.get(5), Some((5, 15)));
        assert_eq!(map.get(8), Some((5, 15)));
        assert_eq!(map.get(15), Some((5, 15)));
        assert_eq!(map.iter().next(), Some((&5, &15)));
    }

    #[test]
    fn test_insert_max_value() {
        let mut map = RMap::new();
        map.insert(u64::MAX);
        assert_eq!(map.get(u64::MAX), Some((u64::MAX, u64::MAX)));
        map.insert(u64::MAX - 1);
        assert_eq!(map.get(u64::MAX - 1), Some((u64::MAX - 1, u64::MAX)));
        assert_eq!(map.get(u64::MAX), Some((u64::MAX - 1, u64::MAX)));
    }

    #[test]
    fn test_get() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3); // Range 1-3
        map.insert(5);
        map.insert(6); // Range 5-6

        assert_eq!(map.get(1), Some((1, 3)));
        assert_eq!(map.get(2), Some((1, 3)));
        assert_eq!(map.get(3), Some((1, 3)));
        assert_eq!(map.get(4), None);
        assert_eq!(map.get(5), Some((5, 6)));
        assert_eq!(map.get(6), Some((5, 6)));
        assert_eq!(map.get(0), None);
        assert_eq!(map.get(7), None);
    }

    #[test]
    fn test_remove_empty() {
        let mut map = RMap::new();
        map.remove(1, 5);
        assert_eq!(map.iter().count(), 0);
    }

    #[test]
    fn test_remove_invalid_range() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2); // 1-2
        map.remove(5, 1); // start > end, should do nothing
        assert_eq!(map.iter().next(), Some((&1, &2)));
    }

    #[test]
    fn test_remove_non_existent() {
        let mut map = RMap::new();
        map.insert(5);
        map.insert(6); // 5-6
        map.remove(1, 3); // Before existing
        assert_eq!(map.iter().next(), Some((&5, &6)));
        map.remove(8, 10); // After existing
        assert_eq!(map.iter().next(), Some((&5, &6)));
        map.remove(1, 10); // Covers existing
        assert_eq!(map.iter().count(), 0);
    }

    #[test]
    fn test_remove_exact_match() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3); // 1-3
        map.insert(5);
        map.insert(6); // 5-6
        map.remove(1, 3);
        assert_eq!(map.get(2), None);
        assert_eq!(map.iter().next(), Some((&5, &6)));
        map.remove(5, 6);
        assert_eq!(map.iter().count(), 0);
    }

    #[test]
    fn test_remove_subset_split() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3);
        map.insert(4);
        map.insert(5); // 1-5
        map.remove(3, 3); // Remove 3 from 1-5 -> (1,2), (4,5)
        assert_eq!(map.get(2), Some((1, 2)));
        assert_eq!(map.get(3), None);
        assert_eq!(map.get(4), Some((4, 5)));
        assert_eq!(map.iter().collect::<Vec<_>>(), vec![(&1, &2), (&4, &5)]);

        // Reset and test another split
        let mut map2 = RMap::new();
        map2.insert(1);
        map2.insert(2);
        map2.insert(3);
        map2.insert(4);
        map2.insert(5); // 1-5
        map2.remove(2, 4); // Remove 2-4 from 1-5 -> (1,1), (5,5)
        assert_eq!(map2.get(1), Some((1, 1)));
        assert_eq!(map2.get(2), None);
        assert_eq!(map2.get(3), None);
        assert_eq!(map2.get(4), None);
        assert_eq!(map2.get(5), Some((5, 5)));
        assert_eq!(map2.iter().collect::<Vec<_>>(), vec![(&1, &1), (&5, &5)]);
    }

    #[test]
    fn test_remove_overlap_start() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3);
        map.insert(4);
        map.insert(5); // 1-5
        map.remove(0, 2); // Remove 0-2 from 1-5 -> (3,5)
        assert_eq!(map.get(1), None);
        assert_eq!(map.get(2), None);
        assert_eq!(map.get(3), Some((3, 5)));
        assert_eq!(map.iter().next(), Some((&3, &5)));
    }

    #[test]
    fn test_remove_overlap_end() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3);
        map.insert(4);
        map.insert(5); // 1-5
        map.remove(4, 6); // Remove 4-6 from 1-5 -> (1,3)
        assert_eq!(map.get(3), Some((1, 3)));
        assert_eq!(map.get(4), None);
        assert_eq!(map.get(5), None);
        assert_eq!(map.iter().next(), Some((&1, &3)));
    }

    #[test]
    fn test_remove_cover_multiple_ranges() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2); // 1-2
        map.insert(4);
        map.insert(5); // 4-5
        map.insert(7);
        map.insert(8); // 7-8

        map.remove(3, 6); // Removes 4-5, no truncation as 3 and 6 are in gaps. (1,2), (7,8)
        assert_eq!(map.get(2), Some((1, 2)));
        assert_eq!(map.get(4), None);
        assert_eq!(map.get(5), None);
        assert_eq!(map.get(7), Some((7, 8)));
        assert_eq!(map.iter().collect::<Vec<_>>(), vec![(&1, &2), (&7, &8)]);

        map.remove(0, 10); // Removes all remaining ranges
        assert_eq!(map.iter().count(), 0);
    }

    #[test]
    fn test_remove_partial_overlap_multiple_ranges() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3); // 1-3
        map.insert(5);
        map.insert(6);
        map.insert(7); // 5-7
        map.insert(9);
        map.insert(10);
        map.insert(11); // 9-11

        map.remove(2, 6); // Affects 1-3 (becomes 1-1) and 5-7 (becomes 7-7)
        assert_eq!(map.get(1), Some((1, 1)));
        assert_eq!(map.get(2), None);
        assert_eq!(map.get(3), None);
        assert_eq!(map.get(5), None);
        assert_eq!(map.get(6), None);
        assert_eq!(map.get(7), Some((7, 7)));
        assert_eq!(map.get(9), Some((9, 11)));
        assert_eq!(
            map.iter().collect::<Vec<_>>(),
            vec![(&1, &1), (&7, &7), (&9, &11)]
        );

        // Reset and test removing all
        let mut map2 = RMap::new();
        map2.insert(1);
        map2.insert(2);
        map2.insert(3);
        map2.insert(5);
        map2.insert(6);
        map2.insert(7);
        map2.insert(9);
        map2.insert(10);
        map2.insert(11);
        map2.remove(0, 20); // remove all
        assert_eq!(map2.iter().count(), 0);
    }

    #[test]
    fn test_remove_touching_boundaries_no_merge() {
        let mut map = RMap::new();
        map.insert(0);
        map.insert(1);
        map.insert(2); // 0-2
        map.insert(4);
        map.insert(5); // 4-5

        // Remove range that is exactly between two existing ranges
        map.remove(3, 3);
        assert_eq!(map.iter().collect::<Vec<_>>(), vec![(&0, &2), (&4, &5)]);
    }

    #[test]
    fn test_remove_max_value_ranges() {
        let mut map = RMap::new();
        map.insert(u64::MAX - 2);
        map.insert(u64::MAX - 1);
        map.insert(u64::MAX); // MAX-2 to MAX

        map.remove(u64::MAX, u64::MAX); // Remove MAX -> (MAX-2, MAX-1)
        assert_eq!(map.get(u64::MAX - 2), Some((u64::MAX - 2, u64::MAX - 1)));
        assert_eq!(map.get(u64::MAX), None);

        map.remove(u64::MAX - 2, u64::MAX - 2); // Remove MAX-2 -> (MAX-1, MAX-1)
        assert_eq!(map.get(u64::MAX - 2), None);
        assert_eq!(map.get(u64::MAX - 1), Some((u64::MAX - 1, u64::MAX - 1)));

        map.remove(u64::MAX - 1, u64::MAX - 1); // Remove MAX-1 -> empty
        assert_eq!(map.iter().count(), 0);

        map.insert(u64::MAX - 1);
        map.insert(u64::MAX); // MAX-1 to MAX
        map.remove(u64::MIN, u64::MAX); // Remove all
        assert_eq!(map.iter().count(), 0);
    }

    #[test]
    fn test_iter() {
        let mut map = RMap::new();
        assert_eq!(map.iter().next(), None);
        map.insert(5);
        map.insert(6); // 5-6
        map.insert(1);
        map.insert(2); // 1-2
        let mut iter = map.iter();
        assert_eq!(iter.next(), Some((&1, &2)));
        assert_eq!(iter.next(), Some((&5, &6)));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn test_first_index() {
        let mut map = RMap::new();
        assert_eq!(map.first_index(), None);

        map.insert(5);
        map.insert(6); // [5, 6]
        assert_eq!(map.first_index(), Some(5));

        map.insert(1); // [1, 1], [5, 6]
        assert_eq!(map.first_index(), Some(1));

        map.remove(0, 4); // [5, 6]
        assert_eq!(map.first_index(), Some(5));

        map.remove(5, 6); // empty
        assert_eq!(map.first_index(), None);
    }

    #[test]
    fn test_last_index() {
        let mut map = RMap::new();
        assert_eq!(map.last_index(), None);

        map.insert(1);
        map.insert(2); // [1, 2]
        assert_eq!(map.last_index(), Some(2));

        map.insert(5); // [1, 2], [5, 5]
        assert_eq!(map.last_index(), Some(5));

        map.insert(6); // [1, 2], [5, 6]
        assert_eq!(map.last_index(), Some(6));

        map.remove(5, 10); // [1, 2]
        assert_eq!(map.last_index(), Some(2));

        map.remove(0, 2); // empty
        assert_eq!(map.last_index(), None);
    }

    #[test]
    fn test_next_gap_empty() {
        let map = RMap::new();
        assert_eq!(map.next_gap(5), (None, None));
    }

    #[test]
    fn test_next_gap_single_range() {
        let mut map = RMap::new();
        map.insert(5);
        map.insert(6);
        map.insert(7); // 5-7
        assert_eq!(map.next_gap(4), (None, Some(5))); // Before range
        assert_eq!(map.next_gap(5), (Some(7), None)); // Start of range
        assert_eq!(map.next_gap(6), (Some(7), None)); // Middle of range
        assert_eq!(map.next_gap(7), (Some(7), None)); // End of range
        assert_eq!(map.next_gap(8), (None, None)); // After range
    }

    #[test]
    fn test_next_gap_multiple_ranges() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2); // 1-2
        map.insert(5);
        map.insert(6); // 5-6
        map.insert(10); // 10-10

        assert_eq!(map.next_gap(0), (None, Some(1))); // Before all
        assert_eq!(map.next_gap(1), (Some(2), Some(5))); // Start of first range
        assert_eq!(map.next_gap(2), (Some(2), Some(5))); // End of first range
        assert_eq!(map.next_gap(3), (None, Some(5))); // Gap between 1st and 2nd
        assert_eq!(map.next_gap(4), (None, Some(5))); // Gap, closer to 2nd
        assert_eq!(map.next_gap(5), (Some(6), Some(10))); // Start of 2nd range
        assert_eq!(map.next_gap(6), (Some(6), Some(10))); // End of 2nd range
        assert_eq!(map.next_gap(7), (None, Some(10))); // Gap between 2nd and 3rd
        assert_eq!(map.next_gap(8), (None, Some(10))); // Gap
        assert_eq!(map.next_gap(9), (None, Some(10))); // Gap, closer to 3rd
        assert_eq!(map.next_gap(10), (Some(10), None)); // Start/End of 3rd range
        assert_eq!(map.next_gap(11), (None, None)); // After all
    }

    #[test]
    fn test_next_gap_value_is_max() {
        let mut map = RMap::new();
        map.insert(u64::MAX - 5);
        map.insert(u64::MAX - 4); // MAX-5 to MAX-4
        map.insert(u64::MAX - 1);
        map.insert(u64::MAX); // MAX-1 to MAX

        assert_eq!(map.next_gap(u64::MAX - 6), (None, Some(u64::MAX - 5)));
        assert_eq!(
            map.next_gap(u64::MAX - 5),
            (Some(u64::MAX - 4), Some(u64::MAX - 1))
        );
        assert_eq!(
            map.next_gap(u64::MAX - 4),
            (Some(u64::MAX - 4), Some(u64::MAX - 1))
        );
        assert_eq!(map.next_gap(u64::MAX - 3), (None, Some(u64::MAX - 1))); // In gap
        assert_eq!(map.next_gap(u64::MAX - 2), (None, Some(u64::MAX - 1))); // In gap
        assert_eq!(map.next_gap(u64::MAX - 1), (Some(u64::MAX), None));
        assert_eq!(map.next_gap(u64::MAX), (Some(u64::MAX), None));
    }

    #[test]
    fn test_odd_ranges() {
        // Insert values
        let mut map = RMap::new();
        map.insert(1);
        map.insert(10);
        map.insert(11);
        map.insert(14);

        // Sanity check next_gap
        assert_eq!(map.next_gap(0), (None, Some(1)));
        assert_eq!(map.next_gap(1), (Some(1), Some(10)));
        assert_eq!(map.next_gap(10), (Some(11), Some(14)));
        assert_eq!(map.next_gap(11), (Some(11), Some(14)));
        assert_eq!(map.next_gap(12), (None, Some(14)));
        assert_eq!(map.next_gap(14), (Some(14), None));
    }

    #[test]
    fn test_missing_items_empty_map() {
        let map = RMap::new();
        assert_eq!(map.missing_items(0, 5), Vec::<u64>::new());
        assert_eq!(map.missing_items(100, 10), Vec::<u64>::new());
    }

    #[test]
    fn test_missing_items_single_gap() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2); // [1, 2]
        map.insert(5);
        map.insert(6); // [1, 2], [5, 6]

        // Gap between ranges: 3, 4
        assert_eq!(map.missing_items(3, 5), vec![3, 4]);
        assert_eq!(map.missing_items(3, 2), vec![3, 4]);
        assert_eq!(map.missing_items(3, 1), vec![3]);
        assert_eq!(map.missing_items(4, 1), vec![4]);
    }

    #[test]
    fn test_missing_items_multiple_gaps() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2); // [1, 2]
        map.insert(5);
        map.insert(6); // [1, 2], [5, 6]
        map.insert(10); // [1, 2], [5, 6], [10, 10]

        // Starting from 0 (before first range)
        assert_eq!(map.missing_items(0, 5), vec![0, 3, 4, 7, 8]);
        assert_eq!(map.missing_items(0, 6), vec![0, 3, 4, 7, 8, 9]);
        assert_eq!(map.missing_items(0, 7), vec![0, 3, 4, 7, 8, 9]);

        // Starting from within first gap
        assert_eq!(map.missing_items(3, 3), vec![3, 4, 7]);
        assert_eq!(map.missing_items(4, 2), vec![4, 7]);

        // Starting from within second gap
        assert_eq!(map.missing_items(7, 10), vec![7, 8, 9]);
        assert_eq!(map.missing_items(8, 2), vec![8, 9]);

        // Starting after last range (no more gaps)
        assert_eq!(map.missing_items(11, 5), Vec::<u64>::new());
        assert_eq!(map.missing_items(100, 10), Vec::<u64>::new());
    }

    #[test]
    fn test_missing_items_starting_in_range() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3); // [1, 3]
        map.insert(7);
        map.insert(8);
        map.insert(9); // [1, 3], [7, 9]

        // Starting within first range
        assert_eq!(map.missing_items(1, 3), vec![4, 5, 6]);
        assert_eq!(map.missing_items(2, 4), vec![4, 5, 6]);
        assert_eq!(map.missing_items(3, 2), vec![4, 5]);

        // Starting within second range
        assert_eq!(map.missing_items(7, 5), Vec::<u64>::new());
        assert_eq!(map.missing_items(8, 3), Vec::<u64>::new());
        assert_eq!(map.missing_items(9, 1), Vec::<u64>::new());
    }

    #[test]
    fn test_missing_items_zero_limit() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(5);

        assert!(map.missing_items(1, 0).is_empty());
    }

    #[test]
    fn test_missing_items_large_gap() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(1000);

        // Large gap between 1 and 1000
        assert_eq!(map.missing_items(2, 5), vec![2, 3, 4, 5, 6]);
        assert_eq!(map.missing_items(995, 5), vec![995, 996, 997, 998, 999]);

        // Request more items than exist in gap
        let items = map.missing_items(2, 998);
        assert_eq!(items.len(), 998);
        assert_eq!(items[0], 2);
        assert_eq!(items[997], 999);
    }

    #[test]
    fn test_missing_items_at_boundaries() {
        let mut map = RMap::new();
        map.insert(5);
        map.insert(6); // [5, 6]
        map.insert(10); // [5, 6], [10, 10]

        // Starting at exact boundary of range start
        assert_eq!(map.missing_items(5, 3), vec![7, 8, 9]);

        // Starting at exact boundary of range end
        assert_eq!(map.missing_items(6, 3), vec![7, 8, 9]);

        // Starting at isolated range
        assert_eq!(map.missing_items(10, 5), Vec::<u64>::new());
    }

    #[test]
    fn test_missing_items_near_max() {
        let mut map = RMap::new();
        map.insert(u64::MAX - 5);
        map.insert(u64::MAX - 3);
        map.insert(u64::MAX);

        // Gap: MAX-4, MAX-2, MAX-1
        assert_eq!(
            map.missing_items(u64::MAX - 6, 5),
            vec![u64::MAX - 6, u64::MAX - 4, u64::MAX - 2, u64::MAX - 1]
        );
        assert_eq!(
            map.missing_items(u64::MAX - 4, 3),
            vec![u64::MAX - 4, u64::MAX - 2, u64::MAX - 1]
        );

        // Starting at MAX (no gaps possible)
        assert_eq!(map.missing_items(u64::MAX, 5), Vec::<u64>::new());
    }

    #[test]
    fn test_missing_items_range_ending_at_max() {
        let mut map = RMap::new();
        map.insert(u64::MAX - 2);
        map.insert(u64::MAX - 1);
        map.insert(u64::MAX); // [MAX-2, MAX]

        assert_eq!(map.missing_items(u64::MAX - 2, 3), Vec::<u64>::new());
        assert_eq!(map.missing_items(u64::MAX - 1, 3), Vec::<u64>::new());
        assert_eq!(map.missing_items(u64::MAX, 3), Vec::<u64>::new());
    }

    #[test]
    fn test_missing_items_contiguous_ranges() {
        let mut map = RMap::new();
        map.insert(1);
        map.insert(2);
        map.insert(3); // [1, 3]
        map.insert(4);
        map.insert(5);
        map.insert(6); // [1, 6] (merged)

        // No gaps in contiguous range
        assert_eq!(map.missing_items(0, 3), vec![0]);
        assert_eq!(map.missing_items(7, 5), Vec::<u64>::new());
    }
}
