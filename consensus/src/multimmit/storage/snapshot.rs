//! Durable machine snapshots, stored outside the safety journal.
//!
//! The store holds one acknowledged machine [`Snapshot`] in a two-copy [`Metadata`] store.
//! [`SnapshotStore::store`] writes the replacement to the older blob first and then mirrors it to
//! the second blob once synced. A crash during the first write leaves the previous snapshot intact
//! while the journal still covers the gap. Once both copies are synced, the caller may prune the
//! covered journal sections without a single-copy checksum mismatch rolling back to an older
//! checkpoint. The snapshot grows with the committee, so keeping it out of the journal frees its
//! size from the journal's per-record bounds.

use crate::{
    multimmit::{
        machine::{Snapshot, SnapshotCodecConfig},
        scheme::Scheme,
    },
    types::Epoch,
};
use commonware_cryptography::Digest;
use commonware_storage::{
    Context as StorageContext,
    metadata::{Config as MetadataConfig, Error as MetadataError, Metadata},
};
use commonware_utils::sequence::U64;

/// The single key under which the newest snapshot lives.
const SNAPSHOT_KEY: u64 = 0;

/// Atomic store for the newest acknowledged machine snapshot.
pub struct SnapshotStore<E: StorageContext, S: Scheme, D: Digest> {
    inner: Metadata<E, U64, Snapshot<S, D>>,
}

/// A snapshot store failure. Fatal to the current instance.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    /// The underlying metadata store failed.
    #[error("checkpoint store failed: {0}")]
    Storage(#[from] MetadataError),
    /// The stored snapshot belongs to another epoch.
    #[error("checkpoint belongs to epoch {actual}, expected {expected}")]
    EpochMismatch { expected: Epoch, actual: Epoch },
}

impl<E, S, D> SnapshotStore<E, S, D>
where
    E: StorageContext,
    S: Scheme,
    D: Digest,
{
    /// Opens the store and returns the newest durable snapshot, if any.
    ///
    /// When a snapshot is present, this ensures both backing copies hold it before returning so an
    /// interrupted second write of [`Self::store`] or a single-copy checksum fallback cannot leave
    /// a stale or damaged backup copy behind a pruned journal. When both copies already match,
    /// this performs no writes.
    pub async fn open(
        context: E,
        partition: String,
        codec: SnapshotCodecConfig,
        epoch: Epoch,
    ) -> Result<(Self, Option<Snapshot<S, D>>), SnapshotError> {
        let inner = Metadata::init(
            context,
            MetadataConfig {
                partition,
                codec_config: codec,
            },
        )
        .await?;
        let snapshot: Option<Snapshot<S, D>> = inner.get(&U64::new(SNAPSHOT_KEY)).cloned();
        if let Some(snapshot) = snapshot.as_ref()
            && snapshot.epoch() != epoch
        {
            return Err(SnapshotError::EpochMismatch {
                expected: epoch,
                actual: snapshot.epoch(),
            });
        }
        let inner = if snapshot.is_some() {
            inner.sync_both().await?
        } else {
            inner
        };
        Ok((Self { inner }, snapshot))
    }

    /// Durably replaces the newest snapshot in both backing copies.
    ///
    /// Writes the replacement to the older blob first, then mirrors it to the other blob once
    /// synced. Callers off the hot path may run it on a task and reclaim the store from the
    /// handle.
    pub async fn store(mut self, snapshot: Snapshot<S, D>) -> Result<Self, SnapshotError> {
        self.inner.put(U64::new(SNAPSHOT_KEY), snapshot);
        let inner = self.inner.sync_both().await?;
        Ok(Self { inner })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::multimmit::{
        config::{Profile, Role, Tuning},
        machine::{CoreState, Cursor},
        mocks::{Committee, FnDsa},
    };
    use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
    use commonware_runtime::{
        Blob as _, ReadOptions, Runner as _, Spawner as _, Storage as _, Supervisor as _,
        WriteOptions, deterministic,
        mocks::{
            DeferredSync, DelayedSyncContext, PendingSyncs, WriteFaultContext, WriteFaults,
            next_pending_sync,
        },
    };

    /// Partition reopened after a snapshot write or an interrupted replacement.
    const PARTITION: &str = "multimmit-checkpoints";

    type TestSnapshot = Snapshot<FnDsa, Sha256Digest>;

    /// Returns the cursor of the snapshot `store` holds, or zero when it is empty.
    fn covered<E: StorageContext>(store: &SnapshotStore<E, FnDsa, Sha256Digest>) -> Cursor {
        store
            .inner
            .get(&U64::new(SNAPSHOT_KEY))
            .map_or(Cursor::zero(), Snapshot::cursor)
    }

    struct Fixture {
        epoch: Epoch,
        codec: SnapshotCodecConfig,
        first: TestSnapshot,
        replacement: TestSnapshot,
    }

    fn fixture() -> Fixture {
        let epoch = Epoch::new(7);
        let committee = Committee::<FnDsa>::builder(7, 1).build();
        let profile: Profile<Sha256Digest> =
            Profile::new::<FnDsa>(committee.config, Role::Observer, Tuning::default()).unwrap();
        let codec = SnapshotCodecConfig::from_profile(&profile);
        let snapshot = CoreState::<Sha256, FnDsa>::fresh(profile)
            .unwrap()
            .machine()
            .live_snapshot_for_test();
        let first = snapshot.clone().at_cursor_for_test(Cursor::new(7));
        let replacement = snapshot.at_cursor_for_test(Cursor::new(11));

        Fixture {
            epoch,
            codec,
            first,
            replacement,
        }
    }

    #[test]
    fn opens_empty() {
        let fixture = fixture();
        deterministic::Runner::default().start(|context| async move {
            let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                context.child("open"),
                PARTITION.into(),
                fixture.codec,
                fixture.epoch,
            )
            .await
            .unwrap();

            assert_eq!(snapshot, None);
            assert_eq!(covered(&store), Cursor::zero());
        });
    }

    #[test]
    fn stores_and_reopens_exact_snapshot() {
        let fixture = fixture();
        deterministic::Runner::default().start(|context| async move {
            let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                context.child("open"),
                PARTITION.into(),
                fixture.codec,
                fixture.epoch,
            )
            .await
            .unwrap();
            assert_eq!(snapshot, None);

            let store = store.store(fixture.first.clone()).await.unwrap();
            assert_eq!(covered(&store), fixture.first.cursor());
            drop(store);

            let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                context.child("reopen"),
                PARTITION.into(),
                fixture.codec,
                fixture.epoch,
            )
            .await
            .unwrap();
            assert_eq!(snapshot, Some(fixture.first.clone()));
            assert_eq!(covered(&store), fixture.first.cursor());
        });
    }

    #[test]
    fn replaces_snapshot() {
        let fixture = fixture();
        deterministic::Runner::default().start(|context| async move {
            let (store, _) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                context.child("open"),
                PARTITION.into(),
                fixture.codec,
                fixture.epoch,
            )
            .await
            .unwrap();
            let store = store.store(fixture.first).await.unwrap();
            let store = store.store(fixture.replacement.clone()).await.unwrap();
            drop(store);

            let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                context.child("reopen"),
                PARTITION.into(),
                fixture.codec,
                fixture.epoch,
            )
            .await
            .unwrap();
            assert_eq!(snapshot, Some(fixture.replacement.clone()));
            assert_eq!(covered(&store), fixture.replacement.cursor());
        });
    }

    #[test]
    fn rejects_snapshot_from_another_epoch() {
        let fixture = fixture();
        deterministic::Runner::default().start(|context| async move {
            let (store, _) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                context.child("open"),
                PARTITION.into(),
                fixture.codec,
                fixture.epoch,
            )
            .await
            .unwrap();
            let store = store.store(fixture.first).await.unwrap();
            drop(store);

            let result = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                context.child("wrong_epoch"),
                PARTITION.into(),
                fixture.codec,
                Epoch::new(fixture.epoch.get() + 1),
            )
            .await;
            assert!(matches!(
                result,
                Err(SnapshotError::EpochMismatch { expected, actual })
                    if expected == Epoch::new(fixture.epoch.get() + 1) && actual == fixture.epoch
            ));
        });
    }

    /// Flips one byte in `blob` of `partition` and syncs it to disk.
    pub(crate) async fn flip_byte(context: &deterministic::Context, partition: &str, blob: &[u8]) {
        let (handle, len) = context.open(partition, blob).await.unwrap();
        assert!(len > 0, "target metadata blob must not be empty");
        let byte = handle
            .read_at(0, 1, ReadOptions::default())
            .await
            .unwrap()
            .coalesce()
            .as_ref()[0];
        handle
            .write_at(0, vec![byte ^ 0x01], WriteOptions::SYNC)
            .await
            .unwrap();
    }

    #[test]
    fn checksum_mismatch_recovers_current_snapshot() {
        let fixture = fixture();
        for name in ["left", "right"] {
            let damaged = name.as_bytes();
            let first = fixture.first.clone();
            let replacement = fixture.replacement.clone();
            let codec = fixture.codec;
            let epoch = fixture.epoch;
            deterministic::Runner::default().start(|context| async move {
                // After the first store, corrupting either copy still recovers that snapshot
                // instead of falling back to an empty store.
                let first_partition = format!("{PARTITION}-first-{name}");
                let (store, _) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    context.child("open_first"),
                    first_partition.clone(),
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                drop(store.store(first.clone()).await.unwrap());
                flip_byte(&context, &first_partition, damaged).await;

                let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    context.child("reopen_first"),
                    first_partition,
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                assert_eq!(snapshot, Some(first.clone()));
                assert_eq!(covered(&store), first.cursor());

                // After replacing a snapshot, corrupting either copy still recovers the
                // replacement instead of rolling back to the previous snapshot.
                let replace_partition = format!("{PARTITION}-replace-{name}");
                let (store, _) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    context.child("open_replace"),
                    replace_partition.clone(),
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                let store = store.store(first).await.unwrap();
                drop(store.store(replacement.clone()).await.unwrap());
                flip_byte(&context, &replace_partition, damaged).await;

                let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    context.child("reopen_replace"),
                    replace_partition.clone(),
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                assert_eq!(snapshot, Some(replacement.clone()));
                assert_eq!(covered(&store), replacement.cursor());
                drop(store);

                // `open` above healed the damaged copy, so flipping both copies now corrupts both
                // and fails closed with a storage corruption error.
                flip_byte(&context, &replace_partition, b"left").await;
                flip_byte(&context, &replace_partition, b"right").await;
                let result = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    context.child("reopen_both_corrupt"),
                    replace_partition,
                    codec,
                    epoch,
                )
                .await;
                assert!(matches!(
                    result,
                    Err(SnapshotError::Storage(MetadataError::Corruption(_)))
                ));
            });
        }
    }

    #[test]
    fn crash_during_second_copy_recovers_replacement_and_open_restores_redundancy() {
        let fixture = fixture();
        for name in ["left", "right"] {
            let damaged = name.as_bytes();
            let epoch = fixture.epoch;
            let codec = fixture.codec;
            let first = fixture.first.clone();
            let replacement = fixture.replacement.clone();
            deterministic::Runner::default().start(|context| async move {
                let partition = format!("{PARTITION}-second-copy-{name}");
                let pending = PendingSyncs::default();
                let faults = WriteFaults::default();
                let storage = WriteFaultContext {
                    inner: DelayedSyncContext {
                        inner: context.child("open"),
                        pending: pending.clone(),
                    },
                    faults: faults.clone(),
                };
                let (store, _) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    storage,
                    partition.clone(),
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                let store = store.store(first).await.unwrap();

                // Let the first replacement copy sync, then fail the second copy's write so the
                // older copy still holds the previous snapshot.
                pending.arm();
                let DeferredSync { release, blocked } = next_pending_sync(&pending);
                let swap_replacement = replacement.clone();
                let swap = context
                    .child("swap")
                    .spawn(move |_| async move { store.store(swap_replacement).await });
                blocked.await.unwrap();
                faults.arm();
                release.send(Ok(())).unwrap();
                assert!(matches!(
                    swap.await.unwrap(),
                    Err(SnapshotError::Storage(_))
                ));

                // Reopening recovers the synced replacement and mirrors it into the other copy so
                // a later single-copy bit flip still recovers the replacement.
                let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    context.child("recover"),
                    partition.clone(),
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                assert_eq!(snapshot, Some(replacement.clone()));
                drop(store);

                // A clean reopen once both copies match performs no writes.
                let clean_faults = WriteFaults::default();
                clean_faults.arm();
                let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    WriteFaultContext {
                        inner: context.child("clean_reopen"),
                        faults: clean_faults,
                    },
                    partition.clone(),
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                assert_eq!(snapshot, Some(replacement.clone()));
                drop(store);

                flip_byte(&context, &partition, damaged).await;
                let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    context.child("reopen_after_flip"),
                    partition,
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                assert_eq!(snapshot, Some(replacement.clone()));
                assert_eq!(covered(&store), replacement.cursor());
            });
        }
    }

    #[test]
    fn failed_replacement_preserves_previous_snapshot() {
        let fixture = fixture();
        deterministic::Runner::default().start(|context| async move {
            let faults = WriteFaults::default();
            let storage = WriteFaultContext {
                inner: context.child("open"),
                faults: faults.clone(),
            };
            let (store, _) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                storage,
                PARTITION.into(),
                fixture.codec,
                fixture.epoch,
            )
            .await
            .unwrap();
            let store = store.store(fixture.first.clone()).await.unwrap();

            faults.arm();
            let result = store.store(fixture.replacement).await;
            assert!(matches!(result, Err(SnapshotError::Storage(_))));
            faults.disarm();

            let storage = WriteFaultContext {
                inner: context.child("reopen"),
                faults,
            };
            let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                storage,
                PARTITION.into(),
                fixture.codec,
                fixture.epoch,
            )
            .await
            .unwrap();
            assert_eq!(snapshot, Some(fixture.first.clone()));
            assert_eq!(covered(&store), fixture.first.cursor());
        });
    }

    #[test]
    fn crash_during_replacement_recovers_old_then_completed_replacement_recovers_new() {
        let fixture = fixture();
        let epoch = fixture.epoch;
        let codec = fixture.codec;
        let first = fixture.first;
        let replacement = fixture.replacement;
        let crash_first = first.clone();
        let crash_replacement = replacement.clone();
        let (_, checkpoint) =
            deterministic::Runner::default().start_and_recover(|context| async move {
                let pending = PendingSyncs::default();
                let storage = DelayedSyncContext {
                    inner: context.child("open"),
                    pending: pending.clone(),
                };
                let (store, _) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    storage,
                    PARTITION.into(),
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                let store = store.store(crash_first).await.unwrap();

                // Crash while the replacement's sync is blocked.
                pending.arm();
                let DeferredSync { release, blocked } = next_pending_sync(&pending);
                let _swap = context
                    .child("swap")
                    .spawn(move |_| async move { store.store(crash_replacement).await });
                blocked.await.unwrap();
                drop(release);
            });

        // The reopened store holds the first snapshot, and a replacement can then complete.
        let recovered_first = first;
        let completed_replacement = replacement.clone();
        let (_, checkpoint) =
            deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
                let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                    context.child("recover_old"),
                    PARTITION.into(),
                    codec,
                    epoch,
                )
                .await
                .unwrap();
                assert_eq!(snapshot, Some(recovered_first));

                let store = store.store(completed_replacement.clone()).await.unwrap();
                assert_eq!(covered(&store), completed_replacement.cursor());
            });

        // The completed replacement survives the next restart.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let (store, snapshot) = SnapshotStore::<_, FnDsa, Sha256Digest>::open(
                context.child("recover_new"),
                PARTITION.into(),
                codec,
                epoch,
            )
            .await
            .unwrap();
            assert_eq!(snapshot, Some(replacement.clone()));
            assert_eq!(covered(&store), replacement.cursor());
        });
    }
}
