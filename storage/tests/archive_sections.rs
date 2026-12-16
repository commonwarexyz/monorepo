//! Section creation, removal and restart through the public archive API.
#![cfg(feature = "std")]

use commonware_runtime::{
    Error as RuntimeError, Runner, Spawner, Storage, Supervisor,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{
        DeferredRemoveContext, DelayedOpenContext, DelayedSyncContext, Gates, MutationFaultContext,
        MutationFaults, PendingSyncs, RecordingContext, fail_pending_syncs,
    },
};
use commonware_storage::{
    archive::{
        Archive as _, Error, Identifier,
        prunable::{Archive, Config},
    },
    journal::Error as JournalError,
    translator::EightCap,
};
use commonware_utils::{NZU16, NZU64, NZUsize, sequence::U64};
use std::time::Duration;

type Records<E> = Archive<EightCap, E, U64, u64>;

fn config() -> Config<EightCap, ()> {
    Config {
        translator: EightCap,
        metadata_partition: "markers".into(),
        key_partition: "keys".into(),
        value_partition: "values".into(),
        key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(8)),
        compression: None,
        codec_config: (),
        items_per_section: NZU64!(4),
        key_write_buffer: NZUsize!(4096),
        value_write_buffer: NZUsize!(4096),
        replay_buffer: NZUsize!(4096),
    }
}

#[test]
fn opening_either_file_can_finish_first() {
    for index_first in [true, false] {
        let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(10))
            .start_and_recover(move |context| async move {
                let pending = Gates::default();
                let gated = DelayedOpenContext {
                    inner: context.child("gated"),
                    pending: pending.clone(),
                };
                let archive = Records::init(gated, config()).await.unwrap();

                // Wait for both opens before releasing either one.
                let value = pending.arm();
                let index = pending.arm();
                let put = context
                    .child("put")
                    .spawn(move |_| async move { archive.put(0, U64::new(0), &10).await });
                value.blocked.await.unwrap();
                index.blocked.await.unwrap();

                // Leave exactly one durable file and fail the other open.
                let (ready, held, partition) = if index_first {
                    (index.release, value.release, "keys")
                } else {
                    (value.release, index.release, "values")
                };
                ready.send(()).unwrap();
                while !context
                    .scan(partition)
                    .await
                    .is_ok_and(|names| names.len() == 1)
                {
                    commonware_runtime::reschedule().await;
                }
                drop(held);
                assert!(matches!(
                    put.await.unwrap(),
                    Err(Error::Journal(JournalError::Runtime(RuntimeError::Closed)))
                ));
            });

        // An incomplete pair exposes nothing. Reusing the section survives a second open.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let archive = Records::init(context.child("recover"), config())
                .await
                .unwrap();
            assert_eq!(archive.first_index(), None);
            drop(archive.put_sync(0, U64::new(1), &11).await.unwrap());
            let archive = Records::init(context.child("reopen"), config())
                .await
                .unwrap();
            assert_eq!(archive.get(Identifier::Index(0)).await.unwrap(), Some(11));
            assert_eq!(
                archive.get(Identifier::Key(&U64::new(0))).await.unwrap(),
                None
            );
        });
    }
}

#[test]
fn rolling_prune_needs_no_write_and_does_not_block_the_next_receipt() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (recorded, calls) = RecordingContext::new(context.child("record"));
        let faults = MutationFaults::default();
        let (storage, deletes) = DeferredRemoveContext::new(MutationFaultContext {
            inner: recorded,
            faults: faults.clone(),
        });
        let archive = Records::init(storage.child("archive"), config()).await.unwrap();

        // Close the partly retired section with a write to its successor.
        let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
        let archive = archive.prune_deferred(1).await.unwrap();
        let (archive, receipt) = archive.put_start_sync(4, U64::new(4), &14).await.unwrap();
        receipt.await.unwrap();
        calls.clear();

        // Block all mutations except queuing the batch. Reads see the new floor immediately.
        faults.allow(0);
        let archive = archive.prune_deferred(4).await.unwrap();
        assert!(!faults.failed());
        assert!(calls.snapshot().writes.is_empty());
        assert_eq!(deletes.follows(), vec![false]);
        assert_eq!(archive.first_index(), Some(4));
        assert_eq!(
            archive.get(Identifier::Key(&U64::new(0))).await.unwrap(),
            None
        );
        assert_eq!(context.scan("keys").await.unwrap().len(), 2);

        // A write in the already open section becomes durable with deletion still parked.
        faults.disarm();
        let (archive, receipt) = archive.put_start_sync(5, U64::new(5), &15).await.unwrap();
        receipt.await.unwrap();
        assert_eq!(deletes.len(), 1);
        assert!(calls.snapshot().removes.is_empty());

        // Each reference disappears before the bytes it addresses.
        deletes.release(&storage.inner).await;
        archive.wait_for_removals().await.unwrap();
        let name = Some(0u64.to_be_bytes().to_vec());
        assert_eq!(
            calls.snapshot().removes,
            vec![("keys".into(), name.clone()), ("values".into(), name)]
        );
        drop(archive);
        let archive = Records::init(context.child("reopen"), config())
            .await
            .unwrap();
        assert_eq!(archive.ranges().collect::<Vec<_>>(), vec![(4, 5)]);
        assert_eq!(archive.get(Identifier::Index(5)).await.unwrap(), Some(15));
    });
}

#[test]
fn published_marker_must_retire_before_deletion() {
    deterministic::Runner::default().start(|context| async move {
        let faults = MutationFaults::default();
        let (storage, deletes) = DeferredRemoveContext::new(MutationFaultContext {
            inner: context.child("storage"),
            faults: faults.clone(),
        });
        let archive = Records::init(storage, config()).await.unwrap();
        let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
        let archive = archive.prune_deferred(1).await.unwrap();

        // An empty sync publishes the previous proof even for a partly pruned section.
        let archive = archive.sync().await.unwrap();
        let archive = archive.sync().await.unwrap();
        faults.allow(0);
        assert!(matches!(
            archive.prune_deferred(4).await,
            Err(Error::Metadata(_))
        ));
        assert!(deletes.is_empty());
        assert_eq!(context.scan("keys").await.unwrap().len(), 1);
        assert_eq!(context.scan("values").await.unwrap().len(), 1);
    });
}

#[test]
fn failed_sync_never_submits_deletion() {
    deterministic::Runner::default().start(|context| async move {
        let pending = PendingSyncs::default();
        let (storage, deletes) = DeferredRemoveContext::new(DelayedSyncContext {
            inner: context.child("storage"),
            pending: pending.clone(),
        });
        let archive = Records::init(storage, config()).await.unwrap();
        let (archive, receipt) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();
        fail_pending_syncs(&pending);
        assert!(archive.prune_deferred(4).await.is_err());
        assert!(receipt.await.is_err());
        assert!(deletes.is_empty());
    });
}

#[test]
fn failed_batch_stops_its_successor_and_surfaces_on_a_noop_prune() {
    deterministic::Runner::default().start(|context| async move {
        let faults = MutationFaults::default();
        let (storage, deletes) = DeferredRemoveContext::new(MutationFaultContext {
            inner: context.child("storage"),
            faults: faults.clone(),
        });
        let archive = Records::init(storage.child("archive"), config()).await.unwrap();
        let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
        let archive = archive.put_sync(4, U64::new(4), &14).await.unwrap();
        let archive = archive.prune_deferred(4).await.unwrap();
        let archive = archive.prune_deferred(8).await.unwrap();
        assert_eq!(deletes.follows(), vec![false, true]);

        // Fail only the first batch. The next one inherits the failure.
        faults.allow(0);
        assert!(deletes.release_one(&storage.inner).await);
        assert!(faults.failed());
        faults.disarm();
        assert!(deletes.release_one(&storage.inner).await);
        assert!(matches!(
            archive.prune_deferred(8).await,
            Err(Error::Journal(JournalError::Runtime(RuntimeError::Io(_))))
        ));
        for partition in ["keys", "values"] {
            assert_eq!(context.scan(partition).await.unwrap().len(), 2);
        }
    });
}

#[test]
fn interrupted_removal_recovers_and_allows_name_reuse() {
    for completed in 0..=2 {
        let (_, checkpoint) =
            deterministic::Runner::default().start_and_recover(move |context| async move {
                let faults = MutationFaults::default();
                let (storage, deletes) = DeferredRemoveContext::new(MutationFaultContext {
                    inner: context.child("storage"),
                    faults: faults.clone(),
                });
                let archive = Records::init(storage.child("archive"), config()).await.unwrap();
                let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
                let archive = archive.put_sync(4, U64::new(4), &14).await.unwrap();
                let archive = archive.sync().await.unwrap();
                let archive = archive.prune_deferred(4).await.unwrap();

                // Stop before either unlink, between the two, or after both.
                faults.allow(completed);
                deletes.release(&storage.inner).await;
                assert_eq!(archive.wait_for_removals().await.is_ok(), completed == 2);
                assert_eq!(
                    context.scan("keys").await.unwrap().len(),
                    if completed == 0 { 2 } else { 1 }
                );
                assert_eq!(
                    context.scan("values").await.unwrap().len(),
                    if completed < 2 { 2 } else { 1 }
                );
            });

        // A surviving index always has its value. A deleted one can start over at byte zero.
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let archive = Records::init(context.child("restart"), config())
                .await
                .unwrap();
            assert_eq!(archive.get(Identifier::Index(4)).await.unwrap(), Some(14));
            assert_eq!(
                archive.get(Identifier::Index(0)).await.unwrap(),
                (completed == 0).then_some(10)
            );
            drop(archive.put_sync(0, U64::new(7), &70).await.unwrap());
            let archive = Records::init(context.child("reopen"), config())
                .await
                .unwrap();
            assert_eq!(
                archive.get(Identifier::Index(0)).await.unwrap(),
                Some(if completed == 0 { 10 } else { 70 })
            );
            assert_eq!(archive.get(Identifier::Index(4)).await.unwrap(), Some(14));
        });
    }
}
