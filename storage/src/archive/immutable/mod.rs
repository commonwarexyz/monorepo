//! An immutable key-value store for ordered data with a minimal memory footprint.
//!
//! Data is stored in a [crate::freezer::Freezer] and a [crate::ordinal::Ordinal] to enable
//! lookups by both index and key with minimal memory overhead.
//!
//! # Uniqueness
//!
//! [Archive] assumes all stored indices are unique. Writing to an occupied index is a no-op.
//! If the same key is associated with multiple indices, there is no guarantee which value will
//! be returned.
//!
//! # Compression
//!
//! [Archive] supports optional zstd compression of freezer values through
//! [Config::freezer_value_compression]. Keep the choice between `None` and `Some(_)` fixed for the
//! life of the archive. Only the compression level may change between initializations when
//! compression is enabled.
//!
//! # Durability and Recovery
//!
//! `put` updates the underlying [crate::freezer::Freezer] and [crate::ordinal::Ordinal]
//! eagerly, but data is not committed until `sync` succeeds. Sync first makes the freezer
//! and ordinal data durable, then commits metadata that names the freezer checkpoint and ordinal
//! section bits. On restart, this metadata is the source of truth: lower-layer data not described by
//! metadata is treated as uncommitted and may be removed during initialization. If no freezer
//! checkpoint has been committed yet, initialization starts from an empty archive.
//!
//! # Reading While Writing
//!
//! Use [Archive::reader] to read by index while the owner writes. The [Reader] sees values
//! published by the latest completed sync and can read them during the next sync.
//! [Archive::prepare_read_by_key] reads one table slot and lets a separate task
//! follow the chain in the flushed key and value journals.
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
//!     archive::{
//!         Archive as _,
//!         immutable::{Archive, Config},
//!     },
//! };
//! use commonware_utils::{NZUsize, NZU16, NZU32, NZU64, NZU8};
//!
//! let executor = deterministic::Runner::default();
//! executor.start(|context| async move {
//!     // Create an archive
//!     let cfg = Config {
//!         metadata_partition: "metadata".into(),
//!         freezer_table_partition: "freezer-table".into(),
//!         freezer_table_initial_size: 65_536,
//!         freezer_table_resize_frequency: NZU8!(4),
//!         freezer_table_resize_chunk_size: NZU32!(16_384),
//!         freezer_key_partition: "freezer-key".into(),
//!         freezer_key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
//!         freezer_value_partition: "freezer-value".into(),
//!         freezer_value_target_size: 1024,
//!         freezer_value_compression: Some(3),
//!         ordinal_partition: "ordinal".into(),
//!         items_per_section: NZU64!(1024),
//!         freezer_key_write_buffer: NZUsize!(1024),
//!         freezer_value_write_buffer: NZUsize!(1024),
//!         ordinal_write_buffer: NZUsize!(1024),
//!         replay_buffer: NZUsize!(1024),
//!         codec_config: (),
//!     };
//!     let mut archive = Archive::init(context, cfg).await.unwrap();
//!
//!     // Put a key
//!     archive = archive.put(1, Sha256::hash(&[b"data"]), &10).await.unwrap();
//!
//!     // Sync the archive
//!     archive.sync().await.unwrap();
//! });

mod storage;
use commonware_runtime::buffer::paged::CacheRef;
use std::num::{NonZeroU8, NonZeroU32, NonZeroU64, NonZeroUsize};
pub use storage::{Archive, Reader};

/// Configuration for [Archive] storage.
#[derive(Clone)]
pub struct Config<C> {
    /// The partition to use for the archive's commit records: the freezer checkpoint and
    /// ordinal bitmaps that recovery uses to keep both stores consistent.
    pub metadata_partition: String,

    /// The partition to use for the archive's freezer table.
    pub freezer_table_partition: String,

    /// The size of the archive's freezer table.
    pub freezer_table_initial_size: u32,

    /// The number of items added to the freezer table before it is resized.
    pub freezer_table_resize_frequency: NonZeroU8,

    /// The number of items to move during each resize operation (many may be required to complete a resize).
    pub freezer_table_resize_chunk_size: NonZeroU32,

    /// The partition to use for the archive's freezer keys.
    pub freezer_key_partition: String,

    /// The page cache to use for the archive's freezer keys.
    pub freezer_key_page_cache: CacheRef,

    /// The partition to use for the archive's freezer values.
    pub freezer_value_partition: String,

    /// The target size of the archive's freezer value sections.
    pub freezer_value_target_size: u64,

    /// The compression level to use for the archive's freezer values.
    pub freezer_value_compression: Option<u8>,

    /// The partition to use for the archive's ordinal.
    pub ordinal_partition: String,

    /// The number of items per section.
    ///
    /// Fixed for the life of the archive's data. Sections and their commit records are addressed
    /// by `index / items_per_section`, and [Archive::init] fails when a committed section no
    /// longer matches this value.
    pub items_per_section: NonZeroU64,

    /// The amount of bytes that can be buffered for the freezer key journal before being
    /// written to a [commonware_runtime::Blob].
    pub freezer_key_write_buffer: NonZeroUsize,

    /// The amount of bytes that can be buffered for the freezer value journal before being
    /// written to a [commonware_runtime::Blob].
    pub freezer_value_write_buffer: NonZeroUsize,

    /// The amount of bytes that can be buffered for the ordinal journal before being
    /// written to a [commonware_runtime::Blob].
    pub ordinal_write_buffer: NonZeroUsize,

    /// The buffer size to use when replaying a [commonware_runtime::Blob].
    pub replay_buffer: NonZeroUsize,

    /// The [commonware_codec::Codec] configuration to use for the value stored in the archive.
    pub codec_config: C,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        archive::{Archive as ArchiveTrait, Error, Identifier, Lookup},
        freezer,
        journal::Error as JournalError,
        ordinal,
    };
    use commonware_codec::{CodecShared, FixedSize as _};
    use commonware_cryptography::{Hasher, Sha256, sha256::Digest};
    use commonware_runtime::{
        Blob as _, Error as RError, Metrics as _, Runner, Spawner as _, Storage as _,
        Supervisor as _, WriteOptions,
        buffer::paged::CacheRef,
        deterministic::{self, FaultConfig, PartialWriteMode, WriteConfig},
        mocks::{
            DelayedReadContext, DelayedSyncContext, Gates, PendingSyncs, drive_pending_syncs,
            next_pending_sync,
        },
        reschedule,
        telemetry::metrics::{has_metric_value, metric_samples},
    };
    use commonware_utils::{
        Array, NZU8, NZU16, NZU32, NZU64, NZUsize, Widen, channel::oneshot, probability,
    };
    use std::num::{NonZeroU16, NonZeroU64};

    const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);

    /// Build a configuration whose small sections spread a few records across several freezer
    /// and ordinal blobs.
    fn config(items_per_section: u64) -> Config<()> {
        Config {
            metadata_partition: "destroy-metadata".into(),
            freezer_table_partition: "destroy-freezer-table".into(),
            freezer_table_initial_size: 4,
            freezer_table_resize_frequency: NZU8!(2),
            freezer_table_resize_chunk_size: NZU32!(2),
            freezer_key_partition: "destroy-freezer-key".into(),
            freezer_key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            freezer_value_partition: "destroy-freezer-value".into(),
            freezer_value_target_size: 64,
            freezer_value_compression: None,
            ordinal_partition: "destroy-ordinal".into(),
            items_per_section: NonZeroU64::new(items_per_section).unwrap(),
            freezer_key_write_buffer: NZUsize!(1024),
            freezer_value_write_buffer: NZUsize!(1024),
            ordinal_write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(1024),
            codec_config: (),
        }
    }

    /// The key stored with `index`.
    fn key(index: u64) -> Digest {
        Sha256::hash(&[&index.to_be_bytes()])
    }

    /// Store `index` as the value of each of `indices` and sync.
    async fn fill<E: crate::Context>(
        mut archive: Archive<E, Digest, i32>,
        indices: impl IntoIterator<Item = u64>,
    ) -> Archive<E, Digest, i32> {
        for index in indices {
            archive = archive
                .put(index, key(index), &(index as i32))
                .await
                .unwrap();
        }
        archive.sync().await.unwrap()
    }

    /// Whether `err` reports a blob that another handle still holds open.
    fn already_open(err: &Error) -> bool {
        matches!(
            err,
            Error::Freezer(freezer::Error::Journal(JournalError::Runtime(
                RError::BlobAlreadyOpen(_, _)
            ))) | Error::Ordinal(ordinal::Error::Runtime(RError::BlobAlreadyOpen(_, _)))
        )
    }

    #[test]
    fn test_reader_is_shareable() {
        fn assert_shareable<T: Clone + Send + Sync + 'static>(_: &T) {}
        fn assert_send<T: Send>(_: T) {}

        // A scoped read needs no static bound on the decoded value.
        fn scoped<E: crate::Context, K: Array, V: CodecShared>(
            archive: &Archive<E, K, V>,
        ) -> Reader<E, V> {
            let reader = archive.reader();
            assert_send(reader.get(0));
            reader
        }

        // A reader with a static value type can move to another task.
        fn check<E: crate::Context, K: Array, V: CodecShared + 'static>(
            archive: &Archive<E, K, V>,
        ) {
            assert_shareable(&scoped(archive));
        }
        let _ = check::<deterministic::Context, Digest, i32>;
    }

    #[test]
    fn prepared_key_reads_hold_the_selected_chain() {
        deterministic::Runner::default().start(|context| async move {
            // A chain that crosses sections and survives a reopen.
            let mut cfg = config(4);
            cfg.freezer_table_initial_size = 1;
            cfg.freezer_table_resize_frequency = NZU8!(255);
            cfg.freezer_value_target_size = 8;
            let archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            assert!(matches!(
                archive.prepare_read_by_key(key(0)).await.unwrap(),
                Lookup::Missing
            ));
            drop(fill(archive, 0..4).await);
            let archive = Archive::<_, Digest, i32>::init(context.child("open"), cfg)
                .await
                .unwrap();

            // Select a hit and a miss before either read starts.
            let Lookup::Read(hit) = archive.prepare_read_by_key(key(0)).await.unwrap() else {
                panic!("flushed keys must be readable");
            };
            let Lookup::Read(miss) = archive.prepare_read_by_key(key(4)).await.unwrap() else {
                panic!("a chain walk must check the full key");
            };

            // A pending record can be seen only through the live handle.
            let archive = archive.put(4, key(4), &4).await.unwrap();
            assert!(matches!(
                archive.prepare_read_by_key(key(4)).await.unwrap(),
                Lookup::Fallback
            ));
            assert_eq!(
                archive.get(Identifier::Key(&key(4))).await.unwrap(),
                Some(4)
            );

            // Publish a new head for each key and drop the writer before polling.
            let archive = archive.put_sync(5, key(0), &5).await.unwrap();
            let Lookup::Read(new) = archive.prepare_read_by_key(key(4)).await.unwrap() else {
                panic!("the next flush must include the new record");
            };
            drop(archive);
            assert_eq!(hit.await.unwrap(), Some(0));
            assert_eq!(miss.await.unwrap(), None);
            assert_eq!(new.await.unwrap(), Some(4));
        });
    }

    #[test]
    fn test_reader_sees_flushed_data_only() {
        deterministic::Runner::default().start(|context| async move {
            let mut archive = Archive::init(context.child("first"), config(4))
                .await
                .unwrap();
            let reader = archive.reader();
            assert_eq!(reader.get(3).await.unwrap(), None);
            assert!(!reader.has(3));

            // A put is a miss until a sync flushes it.
            archive = archive.put(3, key(3), &3).await.unwrap();
            archive = archive.put(9, key(9), &9).await.unwrap();
            for index in [3, 9] {
                assert_eq!(reader.get(index).await.unwrap(), None);
                assert!(!reader.has(index));
            }
            archive = archive.sync().await.unwrap();
            for index in [3, 9] {
                assert_eq!(reader.get(index).await.unwrap(), Some(index as i32));
                assert!(reader.has(index));
            }

            // Index 1 fills a slot below the flushed end of its section and index 5 opens a new
            // section. Both are misses until the next sync, and what was flushed stays readable.
            archive = archive.put(1, key(1), &1).await.unwrap();
            archive = archive.put(5, key(5), &5).await.unwrap();
            for index in [0, 1, 2, 5] {
                assert_eq!(reader.get(index).await.unwrap(), None, "{index}");
                assert!(!reader.has(index), "{index}");
            }
            assert_eq!(reader.get(3).await.unwrap(), Some(3));

            // A start_sync shows them to every clone of the reader.
            let clone = reader.clone();
            let handle;
            (archive, handle) = archive.start_sync().await.unwrap();
            handle.await.unwrap();
            for reader in [&reader, &clone, &archive.reader()] {
                for index in 0..12u64 {
                    let expected = matches!(index, 1 | 3 | 5 | 9).then_some(index as i32);
                    assert_eq!(reader.get(index).await.unwrap(), expected, "{index}");
                    assert_eq!(reader.has(index), expected.is_some());
                }
            }

            // A reader of the reopened archive sees every committed index before any sync, and
            // the old reader stays closed.
            drop(archive);
            let archive = Archive::<_, Digest, i32>::init(context.child("second"), config(4))
                .await
                .unwrap();
            let reopened = archive.reader();
            for index in 0..12u64 {
                let expected = matches!(index, 1 | 3 | 5 | 9).then_some(index as i32);
                assert_eq!(reopened.get(index).await.unwrap(), expected, "{index}");
                assert_eq!(reopened.has(index), expected.is_some());
                assert_eq!(reader.get(index).await.unwrap(), None);
            }
        });
    }

    #[test]
    fn filling_a_hole_completes_only_its_section() {
        deterministic::Runner::default().start(|context| async move {
            // The older section has one hole. The next already holds its first record.
            let archive = Archive::init(context.child("first"), config(4))
                .await
                .unwrap();
            let archive = fill(archive, [0, 1, 3, 4]).await;
            assert!(!archive.reader().has(2));
            drop(archive);

            // Filling the hole joins the runs across the section boundary.
            let archive = Archive::init(context.child("second"), config(4))
                .await
                .unwrap();
            let archive = fill(archive, [2, 2]).await;
            drop(archive);

            // Recovery must recognize the full section and keep the other one sparse.
            let archive = Archive::<_, Digest, i32>::init(context.child("third"), config(4))
                .await
                .unwrap();
            let reader = archive.reader();
            for i in 0..8 {
                assert_eq!(reader.get(i).await.unwrap(), (i <= 4).then_some(i as i32));
            }
        });
    }

    /// A read of an index the view does not list reads no blob, even once a put has written
    /// the record of that index below the flushed end of its section.
    #[test]
    fn test_reader_reads_no_blob_for_unlisted_index() {
        deterministic::Runner::default().start(|context| async move {
            let gates = Gates::default();
            let context = DelayedReadContext {
                inner: context,
                pending: gates.clone(),
            };
            let archive = Archive::init(context.child("storage"), config(4))
                .await
                .unwrap();
            let mut archive = fill(archive, [0, 3]).await;
            let reader = archive.reader();

            // Index 1 fills a slot between two flushed records, so its record is written to the
            // blob at once.
            archive = archive.put(1, key(1), &1).await.unwrap();

            // The next blob read parks at a gate. Reads of unlisted indices still complete.
            let gated = gates.arm();
            for index in [1, 2] {
                assert!(!reader.has(index));
                assert_eq!(reader.get(index).await.unwrap(), None);
            }

            // A read of a listed index must still park at the gate.
            let listed = context.child("listed").spawn({
                let reader = reader.clone();
                move |_| async move { reader.get(3).await }
            });
            gated.blocked.await.unwrap();
            gated.release.send(()).unwrap();
            assert_eq!(listed.await.unwrap().unwrap(), Some(3));

            // The next sync lists index 1.
            archive = archive.sync().await.unwrap();
            assert!(reader.has(1));
            assert_eq!(reader.get(1).await.unwrap(), Some(1));
            assert!(!reader.has(2));
            drop(archive);
        });
    }

    /// A listed record that no longer decodes is an error for a reader, as it is for the
    /// archive.
    #[test]
    fn test_reader_reports_damaged_record() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = config(4);
            let archive = Archive::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            drop(fill(archive, [0, 1]).await);

            // Overwrite the start of the record of index 1. A record is a cursor followed by
            // its checksum.
            let record = (freezer::Cursor::SIZE + 4) as u64;
            let (blob, _) = context
                .open(&cfg.ordinal_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            blob.write_at(record, vec![0xFF; 4], WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            // The commit record still lists index 1, so both report the damage.
            let archive = Archive::<_, Digest, i32>::init(context.child("second"), cfg)
                .await
                .unwrap();
            let reader = archive.reader();
            assert!(matches!(
                archive.get(Identifier::Index(1)).await,
                Err(Error::Ordinal(ordinal::Error::InvalidRecord(1)))
            ));
            assert!(reader.has(1));
            assert!(matches!(
                reader.get(1).await,
                Err(Error::Ordinal(ordinal::Error::InvalidRecord(1)))
            ));
            assert_eq!(reader.get(0).await.unwrap(), Some(0));
        });
    }

    /// A record written but not committed before an unclean exit is not readable after the
    /// restart, even once a later put stores a value of the same size where its value was.
    #[test]
    fn test_reader_misses_uncommitted_record_after_unclean_restart() {
        // Retain every unsynced write across the crash, as a runtime that flushes a reopened
        // blob's pending writes would.
        let faults = FaultConfig {
            reorder_rate: probability!(0.0),
            ..FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            })
        };
        let runner = deterministic::Runner::new(
            deterministic::Config::default().with_storage_fault_config(faults),
        );
        let (_, checkpoint) = runner.start_and_recover(|context| async move {
            // Commit indices 0 and 3, then leave index 1 written and uncommitted.
            let archive = Archive::init(context.child("first"), config(4))
                .await
                .unwrap();
            let archive = fill(archive, [0, 3]).await;
            let archive = archive.put(1, key(1), &1).await.unwrap();
            drop(archive);
        });
        deterministic::Runner::from(checkpoint).start(|context| async move {
            // Index 2 takes the place in the value blob that index 1 had.
            let archive = Archive::<_, Digest, i32>::init(context.child("second"), config(4))
                .await
                .unwrap();
            let archive = fill(archive, [2]).await;
            let reader = archive.reader();
            assert_eq!(archive.get(Identifier::Index(1)).await.unwrap(), None);
            assert_eq!(reader.get(1).await.unwrap(), None);
            assert!(!reader.has(1));
            for index in [0, 2, 3] {
                assert_eq!(reader.get(index).await.unwrap(), Some(index as i32));
            }
        });
    }

    #[test]
    fn test_reader_concurrent_with_writes() {
        const ITEMS: u64 = 100;
        deterministic::Runner::default().start(|context| async move {
            let mut archive = Archive::init(context.child("storage"), config(8))
                .await
                .unwrap();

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

            // Write while the reader runs, out of order within each section, and sync every few
            // puts.
            for index in 0..ITEMS {
                let index = index ^ 3;
                archive = archive
                    .put(index, key(index), &(index as i32))
                    .await
                    .unwrap();
                if index % 5 == 0 {
                    archive = archive.sync().await.unwrap();
                }
            }
            archive = archive.sync().await.unwrap();
            task.await.unwrap();
            drop(archive);
        });
    }

    #[test]
    fn test_reader_reads_while_sync_is_blocked() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let archive =
                drive_pending_syncs(&pending, Archive::init(context.child("storage"), config(4)))
                    .await
                    .unwrap();
            let mut archive = drive_pending_syncs(&pending, fill(archive, 0..6)).await;
            let reader = archive.reader();

            // Put two more indices and park their sync at its first durability operation.
            archive = archive.put(6, key(6), &6).await.unwrap();
            archive = archive.put(8, key(8), &8).await.unwrap();
            assert!(pending.lock().is_empty());
            pending.arm();
            let gate = next_pending_sync(&pending);
            let sync = context
                .child("sync")
                .spawn(move |_| async move { archive.sync().await });
            gate.blocked.await.unwrap();

            // Everything flushed before stays readable, and the new puts are misses.
            for index in 0..6u64 {
                assert_eq!(reader.get(index).await.unwrap(), Some(index as i32));
                assert!(reader.has(index));
            }
            for index in [6, 8] {
                assert_eq!(reader.get(index).await.unwrap(), None);
                assert!(!reader.has(index));
            }

            // The sync completes and shows the new puts.
            gate.release.send(Ok(())).unwrap();
            let archive = drive_pending_syncs(&pending, sync).await.unwrap().unwrap();
            for index in [6, 8] {
                assert_eq!(reader.get(index).await.unwrap(), Some(index as i32));
            }
            drop(archive);
        });
    }

    #[test]
    fn test_reader_closes_with_archive() {
        deterministic::Runner::default().start(|context| async move {
            let gates = Gates::default();
            let context = DelayedReadContext {
                inner: context,
                pending: gates.clone(),
            };
            let archive = Archive::init(context.child("storage"), config(4))
                .await
                .unwrap();
            let archive = fill(archive, 0..6).await;
            let reader = archive.reader();

            // Park a read at a blob read, after it loaded its view.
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

            // The parked read keeps blobs open, so the archive cannot be reopened yet.
            let reopened = Archive::<_, Digest, i32>::init(context.child("early"), config(4)).await;
            assert!(reopened.is_err_and(|err| already_open(&err)));

            // The parked read completes and releases them.
            gated.release.send(()).unwrap();
            assert_eq!(held.await.unwrap().unwrap(), Some(1));

            // The archive reopens. The old reader stays closed and a new one sees every index.
            let archive = Archive::<_, Digest, i32>::init(context.child("late"), config(4))
                .await
                .unwrap();
            assert_eq!(reader.get(1).await.unwrap(), None);
            let reader = archive.reader();
            for index in 0..6 {
                assert_eq!(reader.get(index).await.unwrap(), Some(index as i32));
            }
        });
    }

    /// Reopening with a different `items_per_section` fails instead of addressing committed
    /// sections by the new size.
    #[test]
    fn test_init_rejects_changed_items_per_section() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let key = |index: u64| Sha256::hash(&[&index.to_be_bytes()]);

            // A partial section records its size in its bitmap.
            let archive = Archive::init(context.child("sparse"), config(4))
                .await
                .unwrap();
            let archive = archive.put(0, key(0), &0).await.unwrap();
            let archive = archive.put_sync(5, key(5), &50).await.unwrap();
            drop(archive);
            let result =
                Archive::<_, Digest, i32>::init(context.child("sparse_grown"), config(8)).await;
            assert!(matches!(result, Err(Error::RecordCorrupted)), "{result:?}");
            let result =
                Archive::<_, Digest, i32>::init(context.child("sparse_shrunk"), config(2)).await;
            assert!(matches!(result, Err(Error::RecordCorrupted)), "{result:?}");

            // A complete section records its size only through the length of its ordinal blob.
            Archive::<_, Digest, i32>::init(context.child("reset"), config(4))
                .await
                .unwrap()
                .destroy()
                .await
                .unwrap();
            let mut archive = Archive::init(context.child("full"), config(8))
                .await
                .unwrap();
            for index in 0..8u64 {
                archive = archive
                    .put(index, key(index), &(index as i32))
                    .await
                    .unwrap();
            }
            let archive = archive.sync().await.unwrap();
            drop(archive);
            let result =
                Archive::<_, Digest, i32>::init(context.child("full_shrunk"), config(4)).await;
            assert!(matches!(result, Err(Error::Ordinal(_))), "{result:?}");
            let result =
                Archive::<_, Digest, i32>::init(context.child("full_grown"), config(16)).await;
            assert!(matches!(result, Err(Error::Ordinal(_))), "{result:?}");

            // The original size still opens the complete section.
            let archive = Archive::<_, Digest, i32>::init(context.child("full_same"), config(8))
                .await
                .unwrap();
            for index in 0..8u64 {
                assert_eq!(
                    archive.get(Identifier::Index(index)).await.unwrap(),
                    Some(index as i32)
                );
            }
        });
    }

    /// A destroy interrupted at any point leaves an archive that reopens at its latest commit or
    /// empty, with index and key views agreeing, and that a retried destroy empties, whether or
    /// not pending storage mutations land in call order.
    #[rstest::rstest]
    #[case::in_call_order(false)]
    #[case::reordered(true)]
    fn test_interrupted_destroy_reopens(#[case] reorder: bool) {
        let entries = || -> Vec<(u64, Digest, i32)> {
            (0..11u64)
                .map(|index| {
                    (
                        index,
                        Sha256::hash(&[&index.to_be_bytes()]),
                        index as i32 * 7,
                    )
                })
                .collect()
        };
        let mut interrupted = 0;
        for seed in 0..32u64 {
            // Retain every unsynced write across the crash, as a runtime that flushes a reopened
            // blob's pending writes would.
            let faults = FaultConfig {
                reorder_rate: if reorder {
                    probability!(0.75)
                } else {
                    probability!(0.0)
                },
                ..FaultConfig::default().write(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(1.0),
                    mode: PartialWriteMode::Prefix,
                })
            };
            let runner = deterministic::Runner::new(
                deterministic::Config::default()
                    .with_seed(seed)
                    .with_storage_fault_config(faults),
            );
            let (stopped, checkpoint) = runner.start_and_recover(|context| async move {
                let cfg = config(4);
                let entries = entries();

                // Commit twice so both metadata copies hold a generation, then leave a put
                // uncommitted.
                let mut archive = Archive::init(context.child("first"), cfg).await.unwrap();
                for (index, key, value) in &entries[..5] {
                    archive = archive.put(*index, *key, value).await.unwrap();
                }
                archive = archive.sync().await.unwrap();
                for (index, key, value) in &entries[5..10] {
                    archive = archive.put(*index, *key, value).await.unwrap();
                }
                archive = archive.sync().await.unwrap();
                let (index, key, value) = &entries[10];
                let archive = archive.put(*index, *key, value).await.unwrap();

                // Fail a sample of removals so destroy stops at varying depths, from the first
                // metadata blob through the freezer's own blobs.
                context.storage().set_remove_rate(Some(probability!(0.1)));
                let result = archive.destroy().await;
                context.storage().set_remove_rate(None);
                result.is_err()
            });
            if !stopped {
                continue;
            }
            interrupted += 1;
            deterministic::Runner::from(checkpoint).start(|context| async move {
                let cfg = config(4);
                let entries = entries();

                // The reopened archive holds exactly the entries of the latest commit or none,
                // with index and key views agreeing.
                let archive = Archive::<_, Digest, i32>::init(context.child("second"), cfg.clone())
                    .await
                    .unwrap();
                let mut present = Vec::new();
                for (index, key, value) in &entries {
                    let by_index = archive.get(Identifier::Index(*index)).await.unwrap();
                    assert!(by_index.is_none_or(|stored| stored == *value));
                    assert_eq!(
                        archive.get(Identifier::Key(key)).await.unwrap(),
                        by_index,
                        "seed {seed} index {index}"
                    );
                    assert_eq!(
                        archive.has(Identifier::Index(*index)).await.unwrap(),
                        by_index.is_some()
                    );
                    assert_eq!(
                        archive.has(Identifier::Key(key)).await.unwrap(),
                        by_index.is_some()
                    );
                    if by_index.is_some() {
                        present.push(*index);
                    }
                }
                assert!(
                    [0, 10].contains(&present.len())
                        && present.iter().copied().eq(0..Widen::widen(present.len())),
                    "seed {seed} reopened with {present:?}"
                );

                // A retried destroy completes and leaves nothing behind.
                archive.destroy().await.unwrap();
                let archive = Archive::<_, Digest, i32>::init(context.child("third"), cfg)
                    .await
                    .unwrap();
                assert_eq!(archive.first_index(), None);
            });
        }
        assert!(interrupted > 0, "no seed interrupted destroy");
    }

    #[test]
    fn test_unclean_shutdown() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                metadata_partition: "test-metadata2".into(),
                freezer_table_partition: "test-freezer-table2".into(),
                freezer_table_initial_size: 8192, // Must be power of 2
                freezer_table_resize_frequency: NZU8!(4),
                freezer_table_resize_chunk_size: NZU32!(8192),
                freezer_key_partition: "test-freezer-key2".into(),
                freezer_key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                freezer_value_partition: "test-freezer-value2".into(),
                freezer_value_target_size: 1024 * 1024,
                freezer_value_compression: Some(3),
                ordinal_partition: "test-ordinal2".into(),
                items_per_section: NZU64!(512),
                freezer_key_write_buffer: NZUsize!(1024),
                freezer_value_write_buffer: NZUsize!(1024),
                ordinal_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                codec_config: (),
            };

            // First initialization
            let archive: Archive<_, Digest, i32> =
                Archive::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
            drop(archive);

            // Second initialization
            let mut archive = Archive::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Add some data
            let key1 = Sha256::hash(&[b"key1"]);
            let key2 = Sha256::hash(&[b"key2"]);
            archive = archive.put(1, key1, &2000).await.unwrap();
            archive = archive.put(2, key2, &2001).await.unwrap();

            // Sync archive to save the checkpoint
            let archive = archive.sync().await.unwrap();
            drop(archive);

            // Re-initialize archive (should load from checkpoint)
            let archive = Archive::init(context.child("third"), cfg).await.unwrap();

            // Verify data persisted
            assert_eq!(
                archive
                    .get(crate::archive::Identifier::Key(&key1))
                    .await
                    .unwrap(),
                Some(2000)
            );
            assert_eq!(
                archive
                    .get(crate::archive::Identifier::Key(&key2))
                    .await
                    .unwrap(),
                Some(2001)
            );
        });
    }

    #[test]
    fn test_sync_empty_archive_then_restart() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                metadata_partition: "empty-metadata".into(),
                freezer_table_partition: "empty-freezer-table".into(),
                freezer_table_initial_size: 8192,
                freezer_table_resize_frequency: NZU8!(4),
                freezer_table_resize_chunk_size: NZU32!(8192),
                freezer_key_partition: "empty-freezer-key".into(),
                freezer_key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                freezer_value_partition: "empty-freezer-value".into(),
                freezer_value_target_size: 1024 * 1024,
                freezer_value_compression: Some(3),
                ordinal_partition: "empty-ordinal".into(),
                items_per_section: NZU64!(512),
                freezer_key_write_buffer: NZUsize!(1024),
                freezer_value_write_buffer: NZUsize!(1024),
                ordinal_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                codec_config: (),
            };

            // Initialize archive, sync without writing anything, then drop
            let archive: Archive<_, Digest, i32> =
                Archive::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
            let archive = archive.sync().await.unwrap();
            drop(archive);

            // Re-initializing must not fail with SectionOutOfRange(0).
            let archive: Archive<_, Digest, i32> =
                Archive::init(context.child("second"), cfg.clone())
                    .await
                    .unwrap();

            // Write data after restart to confirm archive is functional
            let key = Sha256::hash(&[b"after-restart"]);
            let archive = archive.put_sync(0, key, &42).await.unwrap();
            drop(archive);

            // Third init to verify persistence
            let archive: Archive<_, Digest, i32> =
                Archive::init(context.child("third"), cfg).await.unwrap();
            assert_eq!(
                archive
                    .get(crate::archive::Identifier::Key(&key))
                    .await
                    .unwrap(),
                Some(42)
            );
        });
    }
}
