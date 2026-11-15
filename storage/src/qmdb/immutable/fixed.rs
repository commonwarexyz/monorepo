//! An immutable authenticated database with fixed-size values.
//!
//! For variable-size values, use [super::variable] instead.

use super::{Config as BaseConfig, operation::Operation as BaseOperation};
use crate::{
    journal::contiguous::fixed::{self, Config as JournalConfig},
    qmdb::value::FixedEncoding,
};

/// Type alias for a fixed-size operation.
pub type Operation<F, K, V> = BaseOperation<F, K, FixedEncoding<V>>;

/// Type alias for the fixed-size immutable database.
pub type Db<F, E, K, V, H, T, S> =
    super::Db<F, E, K, FixedEncoding<V>, fixed::Journal<E, Operation<F, K, V>>, H, T, S>;

/// Type alias for the fixed-size compact immutable db.
pub type CompactDb<F, E, K, V, H, S> = super::CompactDb<F, E, K, FixedEncoding<V>, H, S>;

/// Configuration for a fixed-size immutable authenticated db.
pub type Config<T, S> = BaseConfig<T, JournalConfig, S>;

/// Configuration for a fixed-size compact immutable db.
pub type CompactConfig<S> = super::CompactConfig<(), S>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::{authenticated::Config as MerkleConfig, contiguous::Contiguous as _},
        merkle::{Family, Location, mmb, mmr},
        qmdb::{
            Error,
            immutable::tests::{self, immutable_tests},
            sync::{self, Source as _, source::tests::SequenceSource},
        },
        translator::TwoCap,
    };
    use commonware_codec::FixedSize;
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_macros::{boxed, test_traced};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Metrics, Runner as _, Spawner as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic::{
            self, Config as DeterministicConfig, FaultConfig, PartialWriteMode, WriteConfig,
        },
        mocks::{DelayedSyncContext, PendingSyncs, drive_pending_syncs},
        reschedule,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range, probability};
    use core::{future::Future, pin::Pin, time::Duration};
    use futures::FutureExt as _;
    use std::num::{NonZeroU16, NonZeroUsize};

    const PAGE_SIZE: NonZeroU16 = NZU16!(77);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(9);

    fn config(suffix: &str) -> Config<TwoCap, Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        Config {
            merkle: MerkleConfig {
                partition: format!("metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: crate::journal::authenticated::low_resident_height(),
            },
            log: JournalConfig {
                items_per_blob: NZU64!(5),
                partition: format!("log-{suffix}"),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    /// A prune records its frontier before removing obsolete blobs. If the removal fails, a
    /// bounded open to a commit whose floor precedes the recorded boundary is rejected before it
    /// discards any later operations.
    async fn bounded_init_after_failed_prune<F: Family>(context: deterministic::Context) {
        // Set one key at location 1 and append empty commits at 3, 4, and 5 that keep floor 1.
        // The commit at 5 ends the bounded target size 6.
        let cfg = config("bounded-failed-prune");
        let mut db = Db::<F, _, Digest, Digest, Sha256, _, _>::init(
            context.child("initial"),
            cfg.clone(),
            None,
        )
        .await
        .unwrap();
        let key = Sha256::fill(1);
        let value = Sha256::fill(2);
        let batch = db
            .new_batch()
            .set(key, value)
            .with_inactivity_floor(Location::new(1))
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(batch).await.unwrap();
        for _ in 0..3 {
            let batch = db
                .new_batch()
                .with_inactivity_floor(Location::new(1))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
        }
        let old_end = db.bounds().end;
        assert_eq!(*old_end, 6);

        // A later commit at 6 raises the floor to 6 and defines the latest state.
        let batch = db
            .new_batch()
            .with_inactivity_floor(old_end)
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(batch).await.unwrap();
        let latest_root = db.root();
        let latest_end = db.bounds().end;

        // The frontier becomes durable before the first obsolete blob is released. Failing every
        // removal leaves the frontier at boundary 5 while the blob holding operations 0 to 4
        // stays on disk. The prune returns once the deletion is submitted, and the next prune
        // reports its failure.
        let faults = context.storage_fault_config();
        faults.write().remove_rate = Some(probability!(1.0));
        let db = db.prune(Location::new(5)).await.unwrap();
        faults.write().remove_rate = None;
        assert!(matches!(
            db.prune(Location::new(5)).await,
            Err(Error::Journal(crate::journal::Error::Removal(_)))
        ));

        // The commit ending size 6 declares floor 1, which lies before the recorded boundary.
        let result = Db::<F, _, Digest, Digest, Sha256, _, _>::init(
            context.child("bounded"),
            cfg.clone(),
            Some(old_end),
        )
        .await;
        assert!(matches!(result, Err(Error::HistoricalFloorPruned(size)) if size == old_end));

        // The rejected open truncated nothing, so the latest state reopens intact. Its floor 6
        // makes the key at location 1 inactive, so the index omits it.
        let db = Db::<F, _, Digest, Digest, Sha256, _, _>::init(context.child("latest"), cfg, None)
            .await
            .unwrap();
        assert_eq!(db.bounds().end, latest_end);
        assert_eq!(db.root(), latest_root);
        assert_eq!(db.get(&key).await.unwrap(), None);
        db.destroy().await.unwrap();
    }

    #[test_traced]
    fn test_bounded_init_rejects_pruned_floor_before_truncation_mmr() {
        // A failed blob removal still records the frontier, so a bounded open rejects older floors.
        deterministic::Runner::default().start(bounded_init_after_failed_prune::<mmr::Family>);
    }

    #[test_traced]
    fn test_bounded_init_rejects_pruned_floor_before_truncation_mmb() {
        // A failed blob removal still records the frontier, so a bounded open rejects older floors.
        deterministic::Runner::default().start(bounded_init_after_failed_prune::<mmb::Family>);
    }

    /// Operations a retained blob holds before the authenticated start are unreadable. A sync
    /// (`from_sync`) or a bounded open whose selected commit declares a floor in that padding is
    /// rejected.
    async fn boundary_padding_is_unavailable<F: Family>(
        context: deterministic::Context,
        from_sync: bool,
    ) {
        type TestDb<F> = Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>;

        // Append empty commits at 1 through 4, then set one key at location 5 with a commit at 6
        // whose floor is 5. That commit ends the bounded target size 7, and its floor is the
        // first operation of the second blob.
        let cfg = config("bounded-boundary-blob");
        let mut db = TestDb::<F>::init(context.child("initial"), cfg.clone(), None)
            .await
            .unwrap();
        for _ in 0..4 {
            let batch = db
                .new_batch()
                .with_inactivity_floor(Location::new(0))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
        }
        let key = Sha256::fill(1);
        let value = Sha256::fill(2);
        let batch = db
            .new_batch()
            .set(key, value)
            .with_inactivity_floor(Location::new(5))
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(batch).await.unwrap();
        let old_end = db.bounds().end;

        // The latest commit at 7 keeps floor 5 for the sync case, so syncing to it must replay
        // from operation 5. The bounded case raises the floor to 6, which leaves only the commit
        // at 6 depending on operation 5.
        let batch = db
            .new_batch()
            .with_inactivity_floor(Location::new(if from_sync { 5 } else { 6 }))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
        let latest_root = db.root();
        let latest_end = db.bounds().end;

        // Location 6 falls inside the blob covering 5 to 9, so operation 5 remains on disk.
        let start = Location::new(6);
        if from_sync {
            // The destination already has the suffix and can also obtain its boundary proof.
            let (boundary, _) = db
                .serve(sync::Request::Boundary {
                    size: latest_end,
                    start,
                })
                .await
                .unwrap();
            drop(db);

            // Rebuilding the index needs the key at 5, outside the imported range 6..8.
            let result = sync::sync::<TestDb<F>, _>(sync::Config {
                context: context.child("sync"),
                source: SequenceSource::new(vec![boundary]),
                target: sync::Target {
                    root: latest_root,
                    range: non_empty_range!(start, latest_end),
                },
                max_outstanding_requests: NZUsize!(1),
                fetch_batch_size: NZU64!(8),
                apply_batch_size: NZU64!(8),
                db_config: cfg,
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            })
            .await;
            assert!(matches!(
                result,
                Err(sync::Error::Database(Error::Journal(
                    crate::journal::Error::ItemPruned(5)
                )))
            ));
            return;
        }

        let pins = db.journal.pinned_nodes_at(start).await.unwrap();
        let crate::journal::authenticated::Journal {
            journal,
            frontier,
            hasher,
            ..
        } = db.journal;
        drop(frontier);

        // A synced frontier can fall inside the oldest retained blob. Importing at start 6
        // records that boundary while the backing journal keeps the blob from 5 and reads from 6.
        let journal =
            crate::journal::authenticated::Journal::<F, _, _, Sha256, _>::from_components(
                context.child("import"),
                &cfg.merkle,
                journal,
                hasher,
                start,
                pins,
                NZU64!(8),
            )
            .await
            .unwrap()
            .persist_boundary()
            .await
            .unwrap();
        assert_eq!(journal.retained_start(), Location::new(5));
        assert_eq!(journal.journal.bounds().start, *start);
        assert_eq!(journal.bounds().start, *start);
        drop(journal);

        // The commit ending size 7 declares floor 5, which the retained blob holds but the
        // authenticated journal does not.
        let result = TestDb::<F>::init(context.child("bounded"), cfg.clone(), Some(old_end)).await;
        assert!(matches!(result, Err(Error::HistoricalFloorPruned(size)) if size == old_end));

        // The rejected open truncated nothing, and the latest commit's floor 6 is readable.
        let db = TestDb::<F>::init(context.child("latest"), cfg, None)
            .await
            .unwrap();
        assert_eq!(db.bounds().end, latest_end);
        assert_eq!(db.root(), latest_root);
        db.destroy().await.unwrap();
    }

    #[test_traced]
    fn test_bounded_init_rejects_boundary_padding_mmr() {
        // A bounded open rejects a selected floor held only as padding before the start.
        deterministic::Runner::default()
            .start(|context| boundary_padding_is_unavailable::<mmr::Family>(context, false));
    }

    #[test_traced]
    fn test_bounded_init_rejects_boundary_padding_mmb() {
        // A bounded open rejects a selected floor held only as padding before the start.
        deterministic::Runner::default()
            .start(|context| boundary_padding_is_unavailable::<mmb::Family>(context, false));
    }

    #[test_traced]
    fn test_sync_rejects_boundary_padding_mmr() {
        // A sync rejects a target floor held only as padding before the synced start.
        deterministic::Runner::default()
            .start(|context| boundary_padding_is_unavailable::<mmr::Family>(context, true));
    }

    #[test_traced]
    fn test_sync_rejects_boundary_padding_mmb() {
        // A sync rejects a target floor held only as padding before the synced start.
        deterministic::Runner::default()
            .start(|context| boundary_padding_is_unavailable::<mmb::Family>(context, true));
    }

    async fn open_db<F: Family>(
        context: deterministic::Context,
    ) -> Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential> {
        let cfg = config("partition");
        Db::init(context, cfg, None).await.unwrap()
    }

    /// New batches inherit the parent's or database's inactivity floor but never its metadata, in
    /// both the standard and compact variants.
    #[test_traced]
    fn test_batch_inherits_floor_but_not_metadata() {
        deterministic::Runner::default().start(|context| async move {
            // `$($await)*` is `.await.unwrap()` for the standard variant, whose `get_metadata` is
            // async, and empty for the compact variant.
            macro_rules! check {
                ($db:expr, $($await:tt)*) => {{
                    let db = $db;
                    let parent = db
                        .new_batch()
                        .set(Digest::from([1; 32]), Digest::from([9; 32]))
                        .with_metadata(Digest::from([9; 32]))
                        .with_inactivity_floor(Location::new(1));
                    let parent = parent.merkleize(&db).await.unwrap();
                    let child = parent.new_batch::<Sha256>().merkleize(&db).await.unwrap();
                    let explicit = parent
                        .new_batch::<Sha256>()
                        .with_metadata(Digest::from([9; 32]))
                        .with_metadata(None)
                        .with_inactivity_floor(Location::new(1));
                    let explicit = explicit.merkleize(&db).await.unwrap();
                    assert_eq!(child.root(), explicit.root());
                    assert_eq!(child.bounds().inactivity_floor, Location::new(1));
                    let regressed = parent
                        .new_batch::<Sha256>()
                        .with_inactivity_floor(Location::new(0))
                        .merkleize(&db)
                        .await;
                    assert!(matches!(regressed, Err(Error::FloorRegressed(..))));
                    let db = db.apply_batch(parent).await.unwrap();
                    assert_eq!(db.get_metadata()$($await)*, Some(Digest::from([9; 32])));
                    // A batch from the database matches `explicit` only if it skipped the
                    // database's metadata and inherited its floor.
                    let fresh = db.new_batch().merkleize(&db).await.unwrap();
                    assert_eq!(fresh.root(), explicit.root());
                    let db = db.apply_batch(explicit).await.unwrap();
                    assert_eq!(db.get_metadata()$($await)*, None);
                    let next = db.new_batch().merkleize(&db).await.unwrap();
                    assert_eq!(next.bounds().inactivity_floor, Location::new(1));
                    db.destroy().await.unwrap();
                }};
            }
            check!(open_db::<mmr::Family>(context.child("standard")).await, .await.unwrap());
            check!(open_compact::<mmr::Family>(context.child("compact")).await,);
        });
    }

    async fn open_compact<F: Family>(
        context: deterministic::Context,
    ) -> CompactDb<F, deterministic::Context, Digest, Digest, Sha256, Sequential> {
        let cfg = CompactConfig {
            strategy: Sequential,
            witness: crate::journal::contiguous::variable::Config {
                partition: "compact-immutable-fixed-witness".into(),
                items_per_section: NZU64!(64),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        };
        CompactDb::init(context, cfg, None).await.unwrap()
    }

    /// An immutable db over a delayed-sync storage backend.
    type DelayedDb = Db<
        mmr::Family,
        DelayedSyncContext<deterministic::Context>,
        Digest,
        Digest,
        Sha256,
        TwoCap,
        Sequential,
    >;

    /// Open a [DelayedDb] with `items_per_blob` operations per blob, whose blob syncs park on
    /// `pending`.
    ///
    /// Init durably persists the recovered database, so while syncs park the returned future
    /// must be driven with [drive_pending_syncs] (or the mock unblocked first). An apply that fills
    /// the journal's write buffer or rolls a blob over waits for the in-flight sync, so mid-sync
    /// applies must stay clear of both.
    fn open_delayed_db(
        context: deterministic::Context,
        suffix: &str,
        pending: &PendingSyncs,
        items_per_blob: std::num::NonZeroU64,
    ) -> impl Future<Output = Result<DelayedDb, Error<mmr::Family>>> {
        let mut cfg = config(suffix);
        let page_cache = CacheRef::new(NZU16!(1024), NZUsize!(8));
        cfg.log.items_per_blob = items_per_blob;
        cfg.log.page_cache = page_cache;
        DelayedDb::init(
            DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            },
            cfg,
            None,
        )
    }

    /// Apply a single-key batch writing `key -> value` with inactivity floor `floor`.
    async fn apply_set(
        db: DelayedDb,
        key: Digest,
        value: Digest,
        floor: Location<mmr::Family>,
    ) -> DelayedDb {
        let batch = db
            .new_batch()
            .set(key, value)
            .with_inactivity_floor(floor)
            .merkleize(&db)
            .await
            .unwrap();
        db.apply_batch(batch).await.unwrap()
    }

    /// A sync handle must not block database use while the backend sync is pending.
    #[test_traced]
    fn test_fixed_start_sync_overlaps_work() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_db(
                ctx.child("delayed"),
                "start-sync-overlap",
                &pending,
                NZU64!(1000),
            );
            let mut db = drive_pending_syncs(&pending, open).await.unwrap();
            let key0 = Sha256::fill(1u8);
            let value0 = Sha256::fill(2u8);
            let floor = db.inactivity_floor();
            db = apply_set(db, key0, value0, floor).await;

            let starts_before = pending.starts();
            let entered_before = pending.entered();
            let completions_before = pending.completions();
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(pending.starts() > starts_before);
            assert_eq!(pending.completions(), completions_before);

            // Observe the sync while the database keeps working.
            let waiter = ctx
                .child("await_sync")
                .spawn(|_| async move { handle.await.unwrap() });
            while pending.entered() == entered_before {
                reschedule().await;
            }

            // Reads and applies complete before the sync does.
            assert_eq!(db.get(&key0).await.unwrap(), Some(value0));
            let key1 = Sha256::fill(3u8);
            let value1 = Sha256::fill(4u8);
            let floor = db.inactivity_floor();
            db = apply_set(db, key1, value1, floor).await;
            assert_eq!(
                pending.completions(),
                completions_before,
                "the database made progress while the sync was still in flight"
            );

            pending.unblock();
            waiter.await.unwrap();

            // The mid-sync batch is durable after the next start_sync completes.
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let root = db.root();
            drop(db);

            let db = open_delayed_db(
                ctx.child("reopen"),
                "start-sync-overlap",
                &pending,
                NZU64!(1000),
            )
            .await
            .unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.get(&key1).await.unwrap(), Some(value1));
            db.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_fixed_apply_indexes_while_journal_waits() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|ctx| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_db(
                ctx.child("delayed"),
                "apply-overlap",
                &pending,
                NZU64!(1000),
            );
            let db = drive_pending_syncs(&pending, open).await.unwrap();
            let db = apply_set(db, Sha256::fill(1u8), Sha256::fill(101u8), Location::new(0)).await;
            let (db, handle) = db.start_sync().await.unwrap();

            // Exceed the write buffer so the append must await the outstanding sync.
            let mut batch = db.new_batch();
            for i in 2u8..34 {
                batch = batch.set(Sha256::fill(i), Sha256::fill(i + 100));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            let root = batch.root();
            let completions_before = pending.completions();
            let mut handle = std::pin::pin!(handle);
            assert!(handle.as_mut().now_or_never().is_none());
            let mut apply = std::pin::pin!(db.apply_batch(batch));
            assert!(apply.as_mut().now_or_never().is_none());

            // Indexing finishes while journal I/O is parked; publication waits for both.
            let metrics = ctx.encode();
            assert!(
                metrics.lines().any(|line| line == "delayed_index_items 33"),
                "index inserts must progress while the journal is pending"
            );
            assert!(metrics.lines().any(|line| line == "delayed_size 3"));
            assert_eq!(pending.completions(), completions_before);

            pending.unblock();
            let db = apply.await.unwrap();
            handle.await.unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.bounds().end, Location::new(36));
            let db = db.sync().await.unwrap();
            drop(db);

            let db = open_delayed_db(ctx.child("reopen"), "apply-overlap", &pending, NZU64!(1000))
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            for i in 1u8..34 {
                assert_eq!(
                    db.get(&Sha256::fill(i)).await.unwrap(),
                    Some(Sha256::fill(i + 100))
                );
            }
            db.destroy().await.unwrap();
        });
    }

    /// A sync begun by `start_sync` that fails in flight surfaces the error through both the
    /// returned handle and the next durability operation.
    #[test_traced]
    fn test_fixed_start_sync_failure_propagates() {
        deterministic::Runner::default().start(|ctx| async move {
            // Pass syncs through so opening the database doesn't park.
            let pending = PendingSyncs::default();
            pending.unblock();
            let mut db = open_delayed_db(
                ctx.child("delayed"),
                "start-sync-fail",
                &pending,
                NZU64!(1000),
            )
            .await
            .unwrap();
            let floor = db.inactivity_floor();
            db = apply_set(db, Sha256::fill(1u8), Sha256::fill(2u8), floor).await;

            // Arm all future syncs to resolve to an injected error.
            pending.arm_fail();

            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(
                handle.await.is_err(),
                "the sync handle surfaces the failure"
            );
            let starts_before = pending.starts();
            // A failed mutable method consumes the database per the failures-are-fatal contract.
            assert!(
                db.commit().await.is_err(),
                "the next durability op surfaces the failed in-flight sync"
            );
            assert_eq!(
                pending.starts(),
                starts_before,
                "the surfaced error is the retained failure, not a fresh sync's"
            );
        });
    }

    /// State persisted via an awaited start_sync handle is recovered on reopen.
    #[test_traced]
    fn test_fixed_start_sync_recovery() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            pending.unblock();
            let mut db = open_delayed_db(
                ctx.child("delayed"),
                "start-sync-recovery",
                &pending,
                NZU64!(1000),
            )
            .await
            .unwrap();
            let key = Sha256::fill(1u8);
            let value = Sha256::fill(2u8);
            let floor = db.inactivity_floor();
            db = apply_set(db, key, value, floor).await;

            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let root = db.root();
            drop(db);

            let db = open_delayed_db(
                ctx.child("reopen"),
                "start-sync-recovery",
                &pending,
                NZU64!(1000),
            )
            .await
            .unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.get(&key).await.unwrap(), Some(value));
            db.destroy().await.unwrap();
        });
    }

    /// Pruning drains the in-flight sync before mutating storage.
    #[test_traced]
    fn test_fixed_start_sync_prune_waits() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_db(
                ctx.child("delayed"),
                "start-sync-prune",
                &pending,
                NZU64!(7),
            );
            let mut db = drive_pending_syncs(&pending, open).await.unwrap();
            // Each batch raises the floor to its own key, so the prune below crosses a blob. Nine
            // batches leave the tail blob partly full, so start_sync has a tail to sync.
            for i in 0..9u8 {
                let floor = db.bounds().end;
                let set = apply_set(db, Sha256::fill(i), Sha256::fill(i + 100), floor);
                db = drive_pending_syncs(&pending, set).await;
            }

            let starts_before = pending.starts();
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(pending.starts() > starts_before);

            let floor = db.inactivity_floor();
            assert!(*floor > 0);
            let db = {
                pending.arm();
                let mut prune = std::pin::pin!(db.prune(floor));
                assert!(
                    prune.as_mut().now_or_never().is_none(),
                    "prune proceeded while the started sync was pending"
                );
                assert_eq!(
                    pending.calls(),
                    0,
                    "prune synced while the started sync was pending"
                );
                pending.unblock();
                prune.await.unwrap()
            };
            handle.await.unwrap();
            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_fixed_metrics() {
        deterministic::Runner::default().start(|ctx| async move {
            let db = open_db::<mmr::Family>(ctx.child("db")).await;
            let key = Sha256::fill(1u8);
            let value = Sha256::fill(2u8);
            let batch = db.new_batch().set(key, value).merkleize(&db).await.unwrap();
            let db = db.apply_batch(batch).await.unwrap();
            assert_eq!(db.get(&key).await.unwrap(), Some(value));
            assert_eq!(db.get_many(&[&key]).await.unwrap(), vec![Some(value)]);
            let db = db.commit().await.unwrap();
            let db = db.sync().await.unwrap();
            let (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let _db = db.prune(crate::merkle::Location::new(0)).await.unwrap();

            let metrics = ctx.encode();
            for expected in [
                "db_size 3",
                "db_pruning_boundary 0",
                "db_retained 3",
                "db_inactivity_floor 0",
                "db_last_commit 2",
                "db_get_calls_total 1",
                "db_get_many_calls_total 1",
                "db_lookups_requested_total 2",
                "db_apply_batch_calls_total 1",
                "db_operations_applied_total 2",
                "db_commit_calls_total 1",
                "db_sync_calls_total 1",
                "db_start_sync_calls_total 1",
                "db_prune_calls_total 1",
                "db_get_duration_count 1",
                "db_get_many_duration_count 1",
                "db_apply_batch_duration_count 1",
                "db_commit_duration_count 1",
                "db_sync_duration_count 1",
                "db_prune_duration_count 1",
            ] {
                assert!(metrics.contains(expected), "missing {expected}\n{metrics}");
            }
        });
    }

    /// The retained gauge counts operations from the log's retained start, and the pruning
    /// boundary gauge follows every prune. The retained start moves only when a prune removes a
    /// blob.
    #[test_traced("INFO")]
    fn test_fixed_retained_metrics() {
        deterministic::Runner::default().start(|ctx| async move {
            let assert_gauges = |expected: &[&str]| {
                let metrics = ctx.encode();
                for expected in expected {
                    assert!(
                        metrics.lines().any(|line| line == *expected),
                        "metrics must include {expected}\n{metrics}"
                    );
                }
            };

            // Set eight keys after the initial commit, so the commit at 9 ends the log at 10.
            // Each log blob holds 5 operations.
            let mut db = open_db::<mmr::Family>(ctx.child("db")).await;
            let mut batch = db.new_batch();
            for i in 1..=8u8 {
                batch = batch.set(Sha256::fill(i), Sha256::fill(i));
            }
            let batch = batch
                .with_inactivity_floor(Location::new(8))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();

            // Pruning inside the first blob moves only the pruning boundary.
            db = db.prune(Location::new(2)).await.unwrap();
            assert_gauges(&["db_pruning_boundary 2", "db_retained 10"]);

            // Pruning past the first blob removes it, so the retained start rises to 5.
            db = db.prune(Location::new(7)).await.unwrap();
            assert_gauges(&["db_pruning_boundary 7", "db_retained 5"]);

            // Applying a batch grows the retained count from the same retained start.
            let batch = db
                .new_batch()
                .set(Sha256::fill(9), Sha256::fill(9))
                .with_inactivity_floor(Location::new(8))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
            assert_gauges(&["db_pruning_boundary 7", "db_retained 7"]);

            // A reopen starts the log at the retained start.
            drop(db.sync().await.unwrap());
            let db = open_db::<mmr::Family>(ctx.child("reopen")).await;
            assert_gauges(&["reopen_pruning_boundary 5", "reopen_retained 7"]);
            db.destroy().await.unwrap();
        });
    }

    #[allow(clippy::type_complexity)]
    fn open<F: Family>(
        ctx: deterministic::Context,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Db<
                        F,
                        deterministic::Context,
                        Digest,
                        Digest,
                        Sha256,
                        TwoCap,
                        Sequential,
                    >,
                > + Send,
        >,
    > {
        Box::pin(open_db::<F>(ctx))
    }

    #[allow(clippy::type_complexity)]
    fn open_with_max<F: Family>(
        ctx: deterministic::Context,
        cap: Option<Location<F>>,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>,
                        Error<F>,
                    >,
                > + Send,
        >,
    > {
        Box::pin(async move {
            let cfg = config("partition");
            Db::init(ctx, cfg, cap).await
        })
    }

    fn is_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn assert_db_futures_are_send(
        db: Db<mmr::Family, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>,
        key: Digest,
        loc: crate::merkle::mmr::Location,
    ) {
        is_send(db.get(&key));
        is_send(db.get_metadata());
        is_send(db.proof(loc, NZU64!(1)));
        is_send(db.sync());
    }

    fn small_sections_config(suffix: &str) -> Config<TwoCap, Sequential> {
        let mut cfg = config(suffix);
        cfg.log.items_per_blob = NZU64!(1);
        cfg
    }

    async fn open_small_sections_db<F: Family>(
        context: deterministic::Context,
    ) -> Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential> {
        let cfg = small_sections_config("partition");
        Db::init(context, cfg, None).await.unwrap()
    }

    #[allow(clippy::type_complexity)]
    fn open_small_sections<F: Family>(
        ctx: deterministic::Context,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Db<
                        F,
                        deterministic::Context,
                        Digest,
                        Digest,
                        Sha256,
                        TwoCap,
                        Sequential,
                    >,
                > + Send,
        >,
    > {
        Box::pin(open_small_sections_db::<F>(ctx))
    }

    #[allow(clippy::type_complexity)]
    fn open_small_sections_with_max<F: Family>(
        ctx: deterministic::Context,
        cap: Option<Location<F>>,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>,
                        Error<F>,
                    >,
                > + Send,
        >,
    > {
        Box::pin(async move {
            let cfg = small_sections_config("partition");
            Db::init(ctx, cfg, cap).await
        })
    }

    immutable_tests! {
        test_fixed_merkleize_foreign_db => run_merkleize_foreign_db, pair;
        test_fixed_merkleize_stale_sibling => run_merkleize_stale_sibling, open;
        test_fixed_delayed_merkleize_after_ancestor_apply => run_delayed_merkleize_after_ancestor_apply, open;
        test_fixed_empty => run_empty, open;
        test_fixed_build_basic => run_build_basic, open;
        test_fixed_proof_verify => run_proof_verify, open;
        test_fixed_prune => run_prune, open;
        test_fixed_batch_chain => run_batch_chain, open;
        test_fixed_operations_match_applied_log => run_operations_match_applied_log, open;
        test_fixed_build_and_authenticate => run_build_and_authenticate, open;
        test_fixed_recovery_from_unsynced_commit => run_recovery_from_unsynced_commit, open;
        test_fixed_recovery_from_failed_log_sync => run_recovery_from_failed_log_sync, open;
        test_fixed_pruning => run_pruning, open;
        test_fixed_prune_beyond_floor => run_prune_beyond_floor, open;
        test_fixed_batch_get_read_through => run_batch_get_read_through, open;
        test_fixed_batch_stacked_get => run_batch_stacked_get, open;
        test_fixed_batch_stacked_apply => run_batch_stacked_apply, open;
        test_fixed_batch_speculative_root => run_batch_speculative_root, open;
        test_fixed_merkleized_batch_get => run_merkleized_batch_get, open;
        test_fixed_batch_sequential_apply => run_batch_sequential_apply, open;
        test_fixed_batch_many_sequential => run_batch_many_sequential, open;
        test_fixed_batch_empty_batch => run_batch_empty_batch, open;
        test_fixed_batch_chained_merkleized_get => run_batch_chained_merkleized_get, open;
        test_fixed_batch_large => run_batch_large, open;
        test_fixed_prune_collision_bucket => run_prune_collision_bucket, open_small_sections;
        test_fixed_prune_retires_pruned_sets => run_prune_retires_pruned_sets, open_small_sections;
        test_fixed_batch_metadata => run_batch_metadata, open;
        test_fixed_stale_batch_rejected => run_stale_batch_rejected, open;
        test_fixed_stale_batch_chained => run_stale_batch_chained, open;
        test_fixed_sequential_commit_parent_then_child => run_sequential_commit_parent_then_child, open;
        test_fixed_stale_batch_child_applied_before_parent => run_stale_batch_child_applied_before_parent, open;
        test_fixed_child_root_matches_pending_and_committed => run_child_root_matches_pending_and_committed, open;
        test_fixed_to_batch => run_to_batch, open;
        test_fixed_bounded_initialization_recovery => run_bounded_initialization_recovery, open_with_max;
        test_fixed_bounded_initialization_pruned_target_errors =>
            run_bounded_initialization_pruned_target_errors, open_small_sections_with_max;
        test_fixed_inactivity_floor_tracking => run_inactivity_floor_tracking, open;
        test_fixed_floor_monotonicity => run_floor_monotonicity, open;
        test_fixed_floor_monotonicity_violation => run_floor_monotonicity_violation, open;
        test_fixed_floor_beyond_commit => run_floor_beyond_commit, open;
        test_fixed_chained_floor_regression => run_chained_floor_regression, open;
        test_fixed_chained_floor_beyond_commit => run_chained_floor_beyond_commit, open;
        test_fixed_bounded_initialization_restores_floor => run_bounded_initialization_restores_floor, open_with_max;
        test_fixed_single_commit_live_set => run_single_commit_live_set, open;
        test_fixed_bounded_initialization_after_reopen_with_floor_change =>
            run_bounded_initialization_after_reopen_with_floor_change, open_with_max;
        test_fixed_bounded_initialization_after_reopen_partial_floor_gap =>
            run_bounded_initialization_after_reopen_partial_floor_gap, open_with_max;
        test_fixed_commit_after_sync_recovery => run_commit_after_sync_recovery, open;
        test_fixed_partial_ancestor_commit => run_partial_ancestor_commit, open;
        test_fixed_prune_after_uncommitted_apply_batch_recovery => run_prune_after_uncommitted_apply_batch_recovery, open;
        test_fixed_bounded_initialization_preserves_collision_bucket =>
            run_bounded_initialization_preserves_collision_bucket, open_with_max;
        test_fixed_get_many => run_get_many, open;
        test_fixed_get_many_duplicate_keys => run_get_many_duplicate_keys, open;
        test_fixed_dropped_ancestor_reads => run_dropped_ancestor_reads, open;
        test_fixed_multi_key_batch_reads => run_multi_key_batch_reads, open;
        test_fixed_retained_operations_serve_reads => run_retained_operations_serve_reads, open;
        test_fixed_merkleize_across_prune => run_merkleize_across_prune, open;
        test_fixed_stale_fork_refuses => run_stale_fork_refuses, open;
        test_fixed_snapshot => run_snapshot, open;
        test_fixed_descendant_apply_makes_parent_reads_stale =>
            run_descendant_apply_makes_parent_reads_stale, open;
        test_fixed_reads_ignore_inactive_operations => run_reads_ignore_inactive_operations, open;
        test_fixed_proof_refused_after_sibling_apply => run_proof_refused_after_sibling_apply, open;
    }

    #[boxed]
    async fn assert_compact_root_compatibility<F: Family>(ctx: deterministic::Context) {
        let db = open_db::<F>(ctx.child("db")).await;
        let compact = open_compact::<F>(ctx.child("compact")).await;
        assert_eq!(db.root(), compact.root());

        let k1 = Sha256::fill(1u8);
        let v1 = Sha256::fill(11u8);
        let k2 = Sha256::fill(2u8);
        let v2 = Sha256::fill(22u8);
        let metadata = Sha256::fill(99u8);

        let retained = db
            .new_batch()
            .set(k1, v1)
            .set(k2, v2)
            .with_metadata(Some(metadata))
            .merkleize(&db)
            .await
            .unwrap();
        let compact_batch = compact
            .new_batch()
            .set(k1, v1)
            .set(k2, v2)
            .with_metadata(Some(metadata))
            .merkleize(&compact)
            .await
            .unwrap();

        assert_eq!(retained.root(), compact_batch.root());

        let db = db.apply_batch(retained).await.unwrap();
        let compact = compact.apply_batch(compact_batch).await.unwrap();
        let db = db.commit().await.unwrap();
        let compact = compact.sync().await.unwrap();

        assert_eq!(db.root(), compact.root());
        assert_eq!(compact.get_metadata(), Some(metadata));

        drop(compact);
        let reopened = open_compact::<F>(ctx.child("reopen")).await;
        assert_eq!(db.root(), reopened.root());
        assert_eq!(reopened.get_metadata(), Some(metadata));

        reopened.destroy().await.unwrap();
        db.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_fixed_compact_root_compatibility() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            assert_compact_root_compatibility::<mmr::Family>(ctx).await;
        });
    }

    #[test_traced("INFO")]
    fn test_fixed_compact_root_compatibility_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            assert_compact_root_compatibility::<mmb::Family>(ctx).await;
        });
    }

    /// Reopen at an earlier commit, apply an uncommitted batch over the discarded suffix, then
    /// crash before any sync. Recovery must yield one legitimate history and never splice the new
    /// batch onto the discarded suffix.
    #[test_traced]
    fn test_immutable_fixed_bounded_init_then_set_crash_recovers_history() {
        type TestDb =
            Db<mmr::Family, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>;
        fn key(i: u8) -> Digest {
            Digest::from([i; 32])
        }

        fn value(branch: u8, i: u8) -> Digest {
            let mut bytes = [branch; 32];
            bytes[31] = i;
            Digest::from(bytes)
        }

        // One operation per page makes the initialization truncation page aligned and one blob
        // keeps both histories' writes overlapping.
        fn rebranch_config() -> Config<TwoCap, Sequential> {
            let page_size =
                NonZeroU16::new(<Operation<mmr::Family, Digest, Digest> as FixedSize>::SIZE as u16)
                    .unwrap();
            let mut cfg = config("rebranch");
            cfg.log.items_per_blob = NZU64!(100_000);
            cfg.log.page_cache = CacheRef::new(page_size, PAGE_CACHE_SIZE);
            cfg
        }

        // Keep unsynced writes and drop unsynced resizes at the crash.
        let runtime = DeterministicConfig::default().with_storage_fault_config(
            FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }),
        );
        let ((root_a, root_b, root_n), checkpoint) = deterministic::Runner::new(runtime)
            .start_and_recover(|context| async move {
                let db = TestDb::init(context.child("initial"), rebranch_config(), None)
                    .await
                    .unwrap();

                // A: set k1..k100 and commit.
                let mut batch = db.new_batch();
                for i in 1..=100 {
                    batch = batch.set(key(i), value(1, i));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                assert_eq!(*db.bounds().end, 102);
                let root_a = db.root();

                // B: set k101..k200 and commit.
                let mut batch = db.new_batch();
                for i in 101..=200 {
                    batch = batch.set(key(i), value(2, i));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                assert_eq!(*db.bounds().end, 203);
                let root_b = db.root();
                drop(db);

                // Reopen at A, discarding B.
                let db = TestDb::init(
                    context.child("bounded"),
                    rebranch_config(),
                    Some(Location::new(102)),
                )
                .await
                .unwrap();
                assert_eq!(*db.bounds().end, 102);
                assert_eq!(db.root(), root_a);

                // N: set k201..k250 over B's bytes, then crash without committing. A commit would
                // sync the log and hide a missing initialization sync.
                let mut batch = db.new_batch();
                for i in 201..=250 {
                    batch = batch.set(key(i), value(3, i));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let root_n = batch.root();
                let applied_start = db.bounds().end;
                let db = db.apply_batch(batch).await.unwrap();
                let range = applied_start..db.bounds().end;
                assert_eq!((*range.start, *range.end), (102, 153));
                drop(db);

                (root_a, root_b, root_n)
            });

        let ((size, root), checkpoint) =
            deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
                let db = TestDb::init(context.child("reopen"), rebranch_config(), None)
                    .await
                    .unwrap();

                // Only A, or N applied on A, is a legitimate history. A splice would keep B's tail
                // and serve B's keys.
                let size = *db.bounds().end;
                let root = db.root();
                assert_ne!(root, root_b);
                for i in 1..=100 {
                    assert_eq!(db.get(&key(i)).await.unwrap(), Some(value(1, i)));
                }
                for i in 101..=200 {
                    assert_eq!(db.get(&key(i)).await.unwrap(), None);
                }
                match size {
                    102 => {
                        assert_eq!(root, root_a);
                        for i in 201..=250 {
                            assert_eq!(db.get(&key(i)).await.unwrap(), None);
                        }
                    }
                    153 => {
                        assert_eq!(root, root_n);
                        for i in 201..=250 {
                            assert_eq!(db.get(&key(i)).await.unwrap(), Some(value(3, i)));
                        }
                    }
                    other => panic!("recovered {other} operations from neither history"),
                }

                // Commit on the recovered history so the next restart must reproduce it.
                let batch = db
                    .new_batch()
                    .set(key(255), value(5, 255))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                let size = *db.bounds().end;
                let root = db.root();
                drop(db);
                (size, root)
            });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let db = TestDb::init(context.child("restart"), rebranch_config(), None)
                .await
                .unwrap();
            assert_eq!(*db.bounds().end, size);
            assert_eq!(db.root(), root);
            assert_eq!(db.get(&key(255)).await.unwrap(), Some(value(5, 255)));
            db.destroy().await.unwrap();
        });
    }
}
