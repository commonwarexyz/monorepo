//! A key-value store optimized for atomically committing a small collection of metadata.
//!
//! [Metadata] is a key-value store optimized for tracking a small collection of metadata
//! that allows multiple updates to be committed in a single batch. It is commonly used with
//! a variety of other underlying storage systems to persist application state across restarts.
//!
//! # Format
//!
//! Data stored in [Metadata] is serialized as a sequence of key-value pairs in either a
//! "left" or "right" blob:
//!
//! ```text
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! | 0 | 1 |    ...    | 8 | 9 |10 |11 |12 |13 |14 |15 |16 |  ...  |50 |...|90 |91 |92 |93 |
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! |    Version (u64)  |      Key1     |              Value1           |...|  CRC32(u32)   |
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! ```
//!
//! _To ensure the integrity of the data, a CRC32 checksum is appended to the end of the blob.
//! This ensures that partial writes are detected before any data is relied on._
//!
//! # Atomic Updates
//!
//! To provide support for atomic updates, [Metadata] maintains two blobs: a "left" and a "right"
//! blob. When a new update is committed, it is written to the "older" of the two blobs (indicated
//! by the version persisted). Writes to [commonware_runtime::Blob] are not atomic and may only
//! complete partially, so we only overwrite the "newer" blob once the "older" blob has been synced
//! (otherwise, we would not be guaranteed to recover the latest complete state from disk on
//! restart as half of a blob could be old data and half new data).
//!
//! [Metadata::sync] writes the latest state to one copy, leaving the previous state in the other
//! copy until a later sync overwrites it. Callers that must not fall back to an earlier generation
//! on single-copy corruption can use [Metadata::sync_both], which writes pending changes to the
//! older copy first and then mirrors them to the other copy.
//!
//! # Overwrites and Rewrites
//!
//! When keys and encoded value sizes are stable, [Metadata] overwrites the target blob in place. A
//! store no larger than one blob page ([commonware_runtime::BLOB_PAGE_SIZE]) is written whole, in
//! one write. Larger stores write only the changed values, version, and checksum, so large
//! collections with infrequent changes stay cheap to update. Any other update rewrites the entire
//! blob.
//!
//! # Example
//!
//! ```rust
//! use commonware_runtime::{Spawner, Runner, deterministic};
//! use commonware_storage::metadata::{Metadata, Config};
//! use commonware_utils::sequence::U64;
//!
//! let executor = deterministic::Runner::default();
//! executor.start(|context| async move {
//!     // Create a store
//!     let mut metadata = Metadata::init(context, Config {
//!         partition: "partition".into(),
//!         codec_config: ((0..).into(), ()),
//!     }).await.unwrap();
//!
//!     // Store metadata
//!     metadata.put(U64::new(1), b"hello".to_vec());
//!     metadata.put(U64::new(2), b"world".to_vec());
//!
//!     // Sync the metadata store (batch write changes)
//!     metadata = metadata.sync().await.unwrap();
//!
//!     // Retrieve some metadata
//!     let value = metadata.get(&U64::new(1)).unwrap();
//!
//! });
//! ```

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;
mod storage;

use crate::Error as StorageError;
pub use storage::Metadata;
use thiserror::Error;

/// Errors that can occur when interacting with [Metadata].
#[derive(Debug, Error)]
pub enum Error {
    #[error("runtime error: {0}")]
    Runtime(#[from] commonware_runtime::Error),
    #[error("corruption: {0}")]
    Corruption(String),
}

impl StorageError for Error {
    fn is_closed_or_aborted(&self) -> bool {
        matches!(self, Self::Runtime(err) if err.is_closed_or_aborted())
    }
}

/// Configuration for [Metadata] storage.
#[derive(Clone)]
pub struct Config<C> {
    /// The [commonware_runtime::Storage] partition to use for storing metadata.
    pub partition: String,

    /// The codec configuration to use for the value stored in the metadata.
    pub codec_config: C,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use commonware_codec::{FixedSize, RangeCfg};
    use commonware_cryptography_crc as crc32;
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
    use commonware_utils::{Probability, Widen, probability, sequence::U64};
    use futures::FutureExt as _;
    use rand::{Rng, RngExt as _};
    use std::collections::BTreeMap;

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
    async fn init_single_key<E: crate::Context>(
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
                        context.storage().set_config(FaultConfig {
                            remove_rate: Some(probability!(0.5)),
                            ..Default::default()
                        });
                        let failed = metadata.destroy().await.is_err();
                        context.storage().set_config(FaultConfig::default());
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
    fn test_init_resets_invalid_copy_to_stub_until_sync() {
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
            let first = b"hello".to_vec();
            let second = b"world".to_vec();
            metadata.put(key.clone(), first.clone());
            metadata = metadata.sync().await.unwrap();
            metadata.put(key.clone(), second);
            metadata.sync().await.unwrap();

            // Corrupt one byte of the newer copy, reopen to recover the older copy, and verify
            // that init durably truncated the invalid copy to a 1-byte stub so its payload cannot
            // be restored into a valid generation.
            let (blob, _) = context.open("test", b"left").await.unwrap();
            let orig = blob
                .read_at(0, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref()[0];
            blob.write_at(0, vec![orig ^ 0x01], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(metadata.get(&key).unwrap(), &first);
            drop(metadata);

            let (blob, len) = context.open("test", b"left").await.unwrap();
            assert_eq!(len, 1);
            blob.write_at(0, vec![orig], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("third"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(metadata.get(&key).unwrap(), &first);
            drop(metadata);

            // Corrupting the surviving copy before a sync repairs the stub must fail closed with
            // corruption instead of treating the stub as an empty store.
            let (blob, _) = context.open("test", b"right").await.unwrap();
            let right_byte = blob
                .read_at(0, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref()[0];
            blob.write_at(0, vec![right_byte ^ 0x01], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);

            let result =
                Metadata::<_, U64, Vec<u8>>::init(context.child("fourth"), cfg.clone()).await;
            assert!(matches!(result, Err(Error::Corruption(_))));

            // Restoring the surviving copy and syncing repairs the stub copy cleanly.
            let (blob, _) = context.open("test", b"right").await.unwrap();
            blob.write_at(0, vec![right_byte], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("fifth"), cfg.clone())
                .await
                .unwrap();
            metadata.sync().await.unwrap();

            // Corrupting the original copy now recovers from the repaired stub copy.
            let (blob, _) = context.open("test", b"right").await.unwrap();
            blob.write_at(0, vec![right_byte ^ 0x01], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("sixth"), cfg)
                .await
                .unwrap();
            assert_eq!(metadata.get(&key).unwrap(), &first);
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

    #[test_traced]
    fn test_sync_both_mirrors_and_skips_clean_reopen() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let key = U64::new(1);
            let first = b"first".to_vec();
            let second = b"second".to_vec();
            let third = b"third".to_vec();

            // First commit writes both copies.
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
            metadata.put(key.clone(), first);
            metadata = metadata.sync_both().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 2"), "{buffer}");
            assert!(buffer.contains("first_sync_overwrites_total 0"), "{buffer}");

            // A repeat call when already mirrored performs no writes.
            metadata = metadata.sync_both().await.unwrap();
            let buffer = context.encode();
            assert!(buffer.contains("first_sync_rewrites_total 2"), "{buffer}");
            assert!(buffer.contains("first_sync_overwrites_total 0"), "{buffer}");
            drop(metadata);

            // Clean reopen with matching copies performs no writes on sync_both.
            let faults = WriteFaults::default();
            faults.arm();
            let metadata = Metadata::<_, U64, Vec<u8>>::init(
                WriteFaultContext {
                    inner: context.child("clean_reopen"),
                    faults: faults.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();
            let mut metadata = metadata.sync_both().await.unwrap();
            let buffer = context.encode();
            assert!(
                buffer.contains("clean_reopen_sync_rewrites_total 0"),
                "{buffer}"
            );
            assert!(
                buffer.contains("clean_reopen_sync_overwrites_total 0"),
                "{buffer}"
            );
            faults.disarm();

            // Updating an existing key and syncing both updates both copies.
            metadata.put(key.clone(), second.clone());
            drop(metadata.sync_both().await.unwrap());

            for (name, recover_label, reopen_label) in [
                (b"left".as_slice(), "recover_stub_left", "reopen_stub_left"),
                (
                    b"right".as_slice(),
                    "recover_stub_right",
                    "reopen_stub_right",
                ),
            ] {
                let (blob, _) = context.open("test", name).await.unwrap();
                let orig = blob
                    .read_at(0, 1, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref()[0];
                blob.write_at(0, vec![orig ^ 0x01], WriteOptions::SYNC)
                    .await
                    .unwrap();
                drop(blob);

                // Reopen resets the damaged copy to a 1-byte stub, and sync_both repairs it in a
                // single write.
                let recovered =
                    Metadata::<_, U64, Vec<u8>>::init(context.child(recover_label), cfg.clone())
                        .await
                        .unwrap();
                assert_eq!(recovered.get(&key).unwrap(), &second);
                drop(recovered);

                let (_, stub_len) = context.open("test", name).await.unwrap();
                assert_eq!(stub_len, 1);

                let reopened =
                    Metadata::<_, U64, Vec<u8>>::init(context.child(reopen_label), cfg.clone())
                        .await
                        .unwrap();
                let repaired = reopened.sync_both().await.unwrap();
                let buffer = context.encode();
                assert!(
                    buffer.contains(&format!("{reopen_label}_sync_rewrites_total 1")),
                    "{buffer}"
                );
                // Second call after repair is a no-op.
                let repaired = repaired.sync_both().await.unwrap();
                let buffer = context.encode();
                assert!(
                    buffer.contains(&format!("{reopen_label}_sync_rewrites_total 1")),
                    "{buffer}"
                );
                drop(repaired);
            }

            // A single-copy sync leaves the backup stale; reopening and calling sync_both mirrors
            // it in one write.
            let metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("single_write"), cfg.clone())
                    .await
                    .unwrap();
            drop(metadata.put_sync(key.clone(), third.clone()).await.unwrap());

            let metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("mirror_stale"), cfg.clone())
                    .await
                    .unwrap();
            let metadata = metadata.sync_both().await.unwrap();
            let buffer = context.encode();
            assert!(
                buffer.contains("mirror_stale_sync_rewrites_total 1"),
                "{buffer}"
            );
            drop(metadata);

            // Corrupting either copy independently recovers the mirrored value.
            let (left_blob, left_len) = context.open("test", b"left").await.unwrap();
            let left_bytes = left_blob
                .read_at(0, left_len as usize, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref()
                .to_vec();
            left_blob
                .write_at(0, vec![left_bytes[0] ^ 0x01], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(left_blob);

            let metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("final_right"), cfg.clone())
                    .await
                    .unwrap();
            assert_eq!(metadata.get(&key).unwrap(), &third);
            drop(metadata);

            // Restore left, then corrupt right to verify left also holds the mirrored value.
            let (left_blob, _) = context.open("test", b"left").await.unwrap();
            left_blob
                .write_at(0, left_bytes, WriteOptions::SYNC)
                .await
                .unwrap();
            drop(left_blob);

            let (right_blob, _) = context.open("test", b"right").await.unwrap();
            let right_byte = right_blob
                .read_at(0, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref()[0];
            right_blob
                .write_at(0, vec![right_byte ^ 0x01], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(right_blob);

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("final_left"), cfg)
                .await
                .unwrap();
            assert_eq!(metadata.get(&key).unwrap(), &third);
            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_sync_both_drains_start_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test".into(),
                codec_config: ((0..).into(), ()),
            };
            let key = U64::new(7);
            let first = b"first".to_vec();
            let second = b"second".to_vec();

            // Seed both copies with the initial value.
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("seed"), cfg.clone())
                    .await
                    .unwrap();
            metadata.put(key.clone(), first.clone());
            drop(metadata.sync_both().await.unwrap());

            // Start a pipelined sync for the updated value, then call sync_both while it is in
            // flight.
            let pending = PendingSyncs::default();
            pending.arm();
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(
                DelayedSyncContext {
                    inner: context.child("pipelined"),
                    pending: pending.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();
            metadata.put(key.clone(), second.clone());
            let (metadata, _handle) = metadata.start_sync().await.unwrap();
            let metadata = drive_pending_syncs(&pending, metadata.sync_both())
                .await
                .unwrap();
            let buffer = context.encode();
            assert!(
                buffer.contains("pipelined_sync_rewrites_total 2"),
                "{buffer}"
            );
            drop(metadata);

            // Both copies must already hold the updated value without any further repair.
            let (right_blob, right_len) = context.open("test", b"right").await.unwrap();
            let right_bytes = right_blob
                .read_at(0, right_len as usize, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref()
                .to_vec();
            right_blob
                .write_at(0, vec![right_bytes[0] ^ 0x01], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(right_blob);

            let recovered =
                Metadata::<_, U64, Vec<u8>>::init(context.child("check_left"), cfg.clone())
                    .await
                    .unwrap();
            assert_eq!(recovered.get(&key).unwrap(), &second);
            drop(recovered);

            // Restore right and corrupt left to verify right also holds the updated value.
            let (right_blob, _) = context.open("test", b"right").await.unwrap();
            right_blob
                .write_at(0, right_bytes, WriteOptions::SYNC)
                .await
                .unwrap();
            drop(right_blob);

            let (left_blob, _) = context.open("test", b"left").await.unwrap();
            let left_byte = left_blob
                .read_at(0, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref()[0];
            left_blob
                .write_at(0, vec![left_byte ^ 0x01], WriteOptions::SYNC)
                .await
                .unwrap();
            drop(left_blob);

            let recovered =
                Metadata::<_, U64, Vec<u8>>::init(context.child("check_right"), cfg.clone())
                    .await
                    .unwrap();
            assert_eq!(recovered.get(&key).unwrap(), &second);
            drop(recovered.sync_both().await.unwrap());

            // If an in-flight start_sync fails, sync_both surfaces the error without touching the
            // surviving copy.
            let pending = PendingSyncs::default();
            pending.arm();
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(
                DelayedSyncContext {
                    inner: context.child("fail_pipelined"),
                    pending: pending.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();
            metadata.put(key.clone(), first);
            let (metadata, handle) = metadata.start_sync().await.unwrap();
            drop(handle);
            fail_pending_syncs(&pending);
            assert!(metadata.sync_both().await.is_err());

            let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("after_fail"), cfg)
                .await
                .unwrap();
            assert_eq!(metadata.get(&key).unwrap(), &second);
            metadata.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_sync_both_randomized_interleavings() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let cfg = Config {
                partition: "sync-both-interleavings".into(),
                codec_config: ((0..).into(), ()),
            };
            let mut expected = BTreeMap::<U64, Vec<u8>>::new();
            let pending = PendingSyncs::default();
            pending.arm();
            let mut metadata = Metadata::<_, U64, Vec<u8>>::init(
                DelayedSyncContext {
                    inner: context.child("run"),
                    pending: pending.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();
            let mut sync_both_checks = 0usize;

            for step in 0..200usize {
                let key = U64::new(context.random_range(0..8));
                match context.random_range(0..10) {
                    0..=2 => {
                        let len = context.random_range(0..40);
                        let mut value = vec![0u8; len];
                        context.fill_bytes(&mut value);
                        expected.insert(key.clone(), value.clone());
                        metadata.put(key, value);
                    }
                    3 => {
                        let delta = context.random::<u8>();
                        if let Some(value) = metadata.get_mut(&key) {
                            let expected_value = expected.get_mut(&key).unwrap();
                            if value.is_empty() {
                                value.push(delta);
                                expected_value.push(delta);
                            } else {
                                value[0] = value[0].wrapping_add(delta);
                                expected_value[0] = expected_value[0].wrapping_add(delta);
                            }
                        } else {
                            assert!(!expected.contains_key(&key));
                        }
                    }
                    4 => {
                        let byte = context.random::<u8>();
                        metadata.upsert(key.clone(), |v| v.push(byte));
                        expected.entry(key).or_default().push(byte);
                    }
                    5 => {
                        assert_eq!(metadata.remove(&key), expected.remove(&key));
                    }
                    6 => {
                        let keep_mod = context.random_range(1..=4);
                        metadata.retain(|k, _| u64::from(k).is_multiple_of(keep_mod));
                        expected.retain(|k, _| u64::from(k).is_multiple_of(keep_mod));
                    }
                    7 => {
                        if context.random_bool(0.25) {
                            metadata.clear();
                            expected.clear();
                        } else {
                            metadata = drive_pending_syncs(&pending, metadata.sync())
                                .await
                                .unwrap();
                        }
                    }
                    8 => {
                        let (next, _handle) = drive_pending_syncs(&pending, metadata.start_sync())
                            .await
                            .unwrap();
                        metadata = next;
                    }
                    _ => {
                        metadata = drive_pending_syncs(&pending, metadata.sync_both())
                            .await
                            .unwrap();
                        // Repeat sync_both must be a no-op with zero durability calls.
                        let calls_before = pending.calls();
                        metadata = drive_pending_syncs(&pending, metadata.sync_both())
                            .await
                            .unwrap();
                        assert_eq!(pending.calls(), calls_before, "step {step}");
                        drop(metadata);

                        // Clean reopen under armed write faults must perform no writes and match
                        // the expected map.
                        let faults = WriteFaults::default();
                        faults.arm();
                        let reopened = Metadata::<_, U64, Vec<u8>>::init(
                            WriteFaultContext {
                                inner: context.child("clean"),
                                faults,
                            },
                            cfg.clone(),
                        )
                        .await
                        .unwrap();
                        let reopened = reopened.sync_both().await.unwrap();
                        assert_eq!(reopened.keys().count(), expected.len(), "step {step}");
                        for (k, v) in &expected {
                            assert_eq!(reopened.get(k), Some(v), "step {step}");
                        }
                        drop(reopened);

                        // Periodically verify both copies independently hold the exact expected
                        // map by corrupting each blob in turn without repairing between checks.
                        sync_both_checks += 1;
                        if sync_both_checks.is_multiple_of(3) {
                            let (left_blob, left_len) =
                                context.open(&cfg.partition, b"left").await.unwrap();
                            let left_bytes = left_blob
                                .read_at(0, left_len as usize, ReadOptions::default())
                                .await
                                .unwrap()
                                .coalesce()
                                .as_ref()
                                .to_vec();
                            let (right_blob, right_len) =
                                context.open(&cfg.partition, b"right").await.unwrap();
                            let right_bytes = right_blob
                                .read_at(0, right_len as usize, ReadOptions::default())
                                .await
                                .unwrap()
                                .coalesce()
                                .as_ref()
                                .to_vec();
                            drop(left_blob);
                            drop(right_blob);

                            if !left_bytes.is_empty() && !right_bytes.is_empty() {
                                // Corrupt left -> must recover exact map from right.
                                let (left_blob, _) =
                                    context.open(&cfg.partition, b"left").await.unwrap();
                                left_blob
                                    .write_at(0, vec![left_bytes[0] ^ 0x01], WriteOptions::SYNC)
                                    .await
                                    .unwrap();
                                drop(left_blob);
                                let from_right = Metadata::<_, U64, Vec<u8>>::init(
                                    context.child("from_right"),
                                    cfg.clone(),
                                )
                                .await
                                .unwrap();
                                assert_eq!(from_right.keys().count(), expected.len());
                                for (k, v) in &expected {
                                    assert_eq!(from_right.get(k), Some(v));
                                }
                                drop(from_right);

                                // Restore left, corrupt right -> must recover exact map from left.
                                let (left_blob, _) =
                                    context.open(&cfg.partition, b"left").await.unwrap();
                                left_blob
                                    .write_at(0, left_bytes.clone(), WriteOptions::SYNC)
                                    .await
                                    .unwrap();
                                drop(left_blob);

                                let (right_blob, _) =
                                    context.open(&cfg.partition, b"right").await.unwrap();
                                right_blob
                                    .write_at(0, vec![right_bytes[0] ^ 0x01], WriteOptions::SYNC)
                                    .await
                                    .unwrap();
                                drop(right_blob);
                                let from_left = Metadata::<_, U64, Vec<u8>>::init(
                                    context.child("from_left"),
                                    cfg.clone(),
                                )
                                .await
                                .unwrap();
                                assert_eq!(from_left.keys().count(), expected.len());
                                for (k, v) in &expected {
                                    assert_eq!(from_left.get(k), Some(v));
                                }
                                drop(from_left);

                                // Restore right so the next iteration resumes cleanly.
                                let (right_blob, _) =
                                    context.open(&cfg.partition, b"right").await.unwrap();
                                right_blob
                                    .write_at(0, right_bytes, WriteOptions::SYNC)
                                    .await
                                    .unwrap();
                                drop(right_blob);
                            }
                        }

                        metadata = Metadata::<_, U64, Vec<u8>>::init(
                            DelayedSyncContext {
                                inner: context.child("run"),
                                pending: pending.clone(),
                            },
                            cfg.clone(),
                        )
                        .await
                        .unwrap();
                    }
                }
            }

            let metadata = drive_pending_syncs(&pending, metadata.sync_both())
                .await
                .unwrap();
            assert_eq!(metadata.keys().count(), expected.len());
            for (k, v) in &expected {
                assert_eq!(metadata.get(k), Some(v));
            }
            metadata.destroy().await.unwrap();
        });
    }
}
