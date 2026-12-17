//! Section creation, removal and restart through the public archive API.
#![cfg(feature = "std")]

use commonware_macros::test_traced;
use commonware_runtime::{
    Error as RuntimeError, Runner, Spawner, Storage, Supervisor,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{
        DeferredRemoveContext, DeferredRemoves, DelayedOpenContext, DelayedSyncContext, Gates,
        MutationFaultContext, MutationFaults, PendingSyncs, RecordingContext, SyncFaultContext,
        drive_pending_syncs, fail_pending_syncs, next_pending_sync,
    },
};
use commonware_storage::{
    archive::{
        Archive as _, Error, Identifier,
        prunable::{Archive, Config},
    },
    journal::Error as JournalError,
    metadata::{self, Metadata},
    translator::EightCap,
};
use commonware_utils::{NZU16, NZU64, NZUsize, probability, sequence::U64};
use rstest::rstest;
use std::time::Duration;

type Records<E> = Archive<EightCap, E, U64, u64>;

/// Use four indices per section so pruning to 1 hides a prefix and pruning to 4 deletes it.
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

/// Park batches outside the fault injector so tests can fail individual removals after submission.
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
    let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(10)).start_and_recover(
        move |context| async move {
            // Both opens must start before either one finishes.
            let pending = Gates::default();
            let gated = DelayedOpenContext {
                inner: context.child("gated"),
                pending: pending.clone(),
            };
            let archive = Records::init(gated, config()).await.unwrap();
            let value = pending.arm();
            let index = pending.arm();
            let put = context
                .child("put")
                .spawn(move |_| async move { archive.put(0, U64::new(0), &10).await });
            value.blocked.await.unwrap();
            index.blocked.await.unwrap();

            // Wait for one file to exist before failing the other open.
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
        },
    );

    deterministic::Runner::from(checkpoint).start(|context| async move {
        // The failed append left no record. Reuse the same index with a distinct key.
        let archive = Records::init(context.child("recover"), config())
            .await
            .unwrap();
        assert_eq!(archive.first_index(), None);
        drop(archive.put_sync(0, U64::new(1), &11).await.unwrap());

        // Only the replacement survives a second open.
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

/// A partly pruned section with no marker can retire without delaying the next receipt.
#[rstest]
#[case::in_order([0, 3])]
#[case::out_of_order([3, 0])]
#[test_traced]
fn test_rolling_prune_needs_no_write_and_does_not_block_the_next_receipt(#[case] order: [u64; 2]) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(move |context| async move {
        // Record the writes and deletions that reach storage.
        let (recorded, calls) = RecordingContext::new(context.child("record"));
        let (storage, deletes, faults) = deferred_removals(recorded);
        let mut archive = Records::init(storage.child("archive"), config())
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
        assert_eq!(context.scan("keys").await.unwrap().len(), 2);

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
            let mut archive = Records::init(delayed, config()).await.unwrap();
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
            assert!(futures::poll!(&mut receipt).is_pending());
        });

    // The in-memory floor resets. The acknowledged write survives with or without a marker.
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let archive = Records::init(context, config()).await.unwrap();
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
            // Keep index 1 live in section 0 and retire index 0 before writing to sections 4 and 8.
            let archive = Records::init(context, config()).await.unwrap();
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
                partition: config().metadata_partition,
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
        let archive = Records::init(storage.child("archive"), config())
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
            publish
                .release
                .send(Err(RuntimeError::WriteFailed))
                .unwrap();
            assert!(matches!(
                prune.await.unwrap(),
                Err(Error::Metadata(metadata::Error::Runtime(
                    RuntimeError::WriteFailed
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
        for partition in ["keys", "values"] {
            assert_eq!(
                context.scan(partition).await.unwrap().len(),
                usize::from(fail)
            );
        }
        let archive = Records::init(context, config()).await.unwrap();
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
        let archive = Records::init(storage, config()).await.unwrap();
        let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
        let (archive, _) = archive.start_prune(1).await.unwrap();

        // With no new writes, a sync can publish section 0's marker.
        let archive = archive.sync().await.unwrap();

        // Stop the prune at the durability barrier for clearing that marker.
        pending.arm();
        let mut prune = std::pin::pin!(archive.start_prune(4));
        while pending.calls() == 0 {
            assert!(futures::poll!(prune.as_mut()).is_pending());
            commonware_runtime::reschedule().await;
        }
        assert!(deletes.is_empty());

        // A failed barrier must leave both files available for recovery.
        fail_pending_syncs(&pending);
        assert!(matches!(prune.await, Err(Error::Metadata(_))));
        assert!(deletes.is_empty());
        assert_eq!(context.scan("keys").await.unwrap().len(), 1);
        assert_eq!(context.scan("values").await.unwrap().len(), 1);
    });
}

/// A failure of either file's sync reaches the original receipt and prevents deletion.
#[rstest]
#[case::index("keys")]
#[case::values("values")]
#[test_traced]
fn test_failed_sync_never_submits_deletion(#[case] partition: &'static str) {
    deterministic::Runner::default().start(move |context| async move {
        // Fail only one side of the joint sync, leaving the receipt outstanding.
        let (storage, deletes) = DeferredRemoveContext::new(SyncFaultContext {
            inner: context,
            fail_partition: partition.into(),
        });
        let archive = Records::init(storage, config()).await.unwrap();
        let (archive, receipt) = archive.put_start_sync(0, U64::new(0), &10).await.unwrap();

        // Even a successful index sync cannot release the pair if the value sync fails.
        assert!(matches!(
            archive.start_prune(4).await,
            Err(Error::Journal(JournalError::Runtime(RuntimeError::Io(_))))
        ));
        assert!(matches!(receipt.await, Err(RuntimeError::Io(_))));
        assert!(deletes.is_empty());
    });
}

/// An inline removal failure must reach the prune that submitted the batch.
#[test_traced]
fn test_start_prune_reports_inline_failure() {
    deterministic::Runner::default().start(|context| async move {
        // Sync the record before injecting a fault in the first removal.
        let archive = Records::init(context.child("archive"), config())
            .await
            .unwrap();
        let archive = archive.put_sync(0, U64::new(0), &10).await.unwrap();
        context.storage().set_remove_rate(Some(probability!(1.0)));

        // Deterministic storage finishes the batch before returning its handle.
        assert!(matches!(
            archive.start_prune(4).await,
            Err(Error::Journal(JournalError::Runtime(RuntimeError::Io(_))))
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
        let archive = Records::init(storage.child("archive"), config())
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
            Err(Error::Journal(JournalError::Runtime(RuntimeError::Io(_))))
        ));
        assert!(matches!(removal.await, Err(RuntimeError::Io(_))));
        for partition in ["keys", "values"] {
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
        let archive = Records::init(storage.child("archive"), config())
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
        let mut finish = std::pin::pin!(async move {
            match min {
                Some(min) => archive.prune(min).await.map(drop),
                None => archive.destroy().await,
            }
        });
        assert!(futures::poll!(finish.as_mut()).is_pending());

        // Fail the parked batch. Neither operation may start another removal.
        faults.allow(0);
        deletes.release(&storage.inner).await;
        assert!(faults.failed());
        faults.disarm();
        assert!(matches!(
            finish.await,
            Err(Error::Journal(JournalError::Runtime(RuntimeError::Io(_))))
        ));
        assert!(matches!(removal.await, Err(RuntimeError::Io(_))));
        assert!(calls.snapshot().removes.is_empty());
    });
}

/// A later durable write survives every interruption of a two-section deletion.
#[test_traced]
fn test_interrupted_removal_recovers_and_allows_name_reuse() {
    for completed in 0..=4 {
        let (_, checkpoint) =
            deterministic::Runner::default().start_and_recover(move |context| async move {
                // Sync all three sections together, then publish their markers on an empty sync.
                let (recorded, calls) = RecordingContext::new(context);
                let (storage, deletes, faults) = deferred_removals(recorded);
                let mut archive = Records::init(storage.child("archive"), config())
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
                            Err(Error::Journal(JournalError::Runtime(RuntimeError::Io(_))))
                        ));
                    }
                }
                let removals = [("keys", 0u64), ("keys", 4), ("values", 0), ("values", 4)].map(
                    |(partition, section)| {
                        (partition.to_owned(), Some(section.to_be_bytes().to_vec()))
                    },
                );
                assert_eq!(calls.snapshot().removes, &removals[..completed as usize]);
            });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            // Surviving indexes recover their values. Recovery removes any orphan values.
            let archive = Records::init(context.child("restart"), config())
                .await
                .unwrap();
            let keys = context.scan("keys").await.unwrap();
            assert_eq!(context.scan("values").await.unwrap(), keys);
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
            let archive = Records::init(context.child("reopen"), config())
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
